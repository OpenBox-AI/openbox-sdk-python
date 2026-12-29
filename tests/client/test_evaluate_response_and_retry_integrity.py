"""A known refusal survives a broken body, a retry repeats the same event, and
``on_fallback`` reports only what the SDK itself let through."""

from __future__ import annotations

import base64
import copy
import hashlib
import json

import httpx
import pytest
from identity_fixtures import make_did_identity, make_okta_identity
from test_keycloak_workload_identity import PRIVATE_KEY, WorkloadServer

import openbox_core.client as client_module
from openbox_core.approvals import ApprovalPoller
from openbox_core.client import EvaluationClient
from openbox_core.config import OpenBoxConfig
from openbox_core.context import ContextStore
from openbox_core.contracts.events import workflow_started
from openbox_core.contracts.results import Verdict
from openbox_core.errors import GovernanceAPIError, GovernanceRefusedError
from openbox_core.runtime import OpenBoxRuntime

MODES = ["fail_open", "fail_closed"]


@pytest.fixture(autouse=True)
def _no_backoff_sleep(monkeypatch):
    monkeypatch.setattr(client_module, "_RETRY_BACKOFF_SECONDS", 0.0)


def make_client(handler, **kw) -> EvaluationClient:
    transport = httpx.MockTransport(handler)
    return EvaluationClient(
        "https://core.test", "obx_test_abc", transport=transport, async_transport=transport, **kw
    )


async def evaluate(client, payload, *, use_async):
    return await client.aevaluate(payload) if use_async else client.evaluate(payload)


# ── The body breaks after the status arrived ──────────────────────────────


class BrokenStream(httpx.SyncByteStream, httpx.AsyncByteStream):
    """Yields a partial body, then fails. ``close`` may fail too, as it can on
    a connection that is already gone."""

    def __init__(self, error, *, partial=b'{"verdict": "allow"', close_error=None):
        self.error, self.partial, self.close_error = error, partial, close_error
        self.closed = False

    def __iter__(self):
        yield self.partial
        raise self.error

    async def __aiter__(self):
        yield self.partial
        raise self.error

    def close(self):
        self.closed = True
        if self.close_error:
            raise self.close_error

    async def aclose(self):
        self.close()


class BrokenBodyCore:
    def __init__(self, status, error, **stream_kw):
        self.status, self.error, self.stream_kw = status, error, stream_kw
        self.streams: list[BrokenStream] = []

    def __call__(self, request):
        self.streams.append(BrokenStream(self.error, **self.stream_kw))
        return httpx.Response(self.status, stream=self.streams[-1])


READ_ERRORS = [
    pytest.param(httpx.RemoteProtocolError("peer closed"), id="RemoteProtocolError"),
    pytest.param(httpx.ReadTimeout("slow"), id="ReadTimeout"),
    pytest.param(httpx.ReadError("reset"), id="ReadError"),
]


@pytest.mark.parametrize("use_async", [False, True], ids=["sync", "async"])
@pytest.mark.parametrize("error", READ_ERRORS)
@pytest.mark.parametrize("status", [401, 402, 403])
class TestRefusalSurvivesABrokenBody:
    @pytest.mark.parametrize("on_api_error", MODES)
    async def test_evaluate(self, status, error, use_async, on_api_error):
        core, fallbacks = BrokenBodyCore(status, error), []
        client = make_client(core, on_api_error=on_api_error, on_fallback=fallbacks.append)
        with pytest.raises(GovernanceRefusedError) as exc_info:
            await evaluate(client, {"x": 1}, use_async=use_async)
        assert exc_info.value.status_code == status
        assert [s.closed for s in core.streams] == [True]  # one request, closed
        assert fallbacks == []

    async def test_operation_never_runs(self, status, error, use_async):
        core, fallbacks, runs = BrokenBodyCore(status, error), [], []
        config = OpenBoxConfig(api_url="https://core.test", api_key="obx_test_abc")
        runtime = OpenBoxRuntime(
            config,
            client=make_client(core, on_fallback=fallbacks.append),
            context_store=ContextStore(),
        )
        event = workflow_started(workflow_id="wf", run_id="run", workflow_type="Agent")
        with pytest.raises(GovernanceRefusedError):
            if use_async:
                await runtime.aevaluate_lifecycle(event)
            else:
                runtime.evaluate_lifecycle(event)
            runs.append("ran")
        assert (runs, fallbacks, len(core.streams)) == ([], [], 1)

    async def test_approval_poll(self, status, error, use_async):
        core = BrokenBodyCore(status, error)
        poller = ApprovalPoller(
            make_client(core), poll_interval_seconds=0.0, max_consecutive_failures=3
        )
        with pytest.raises(GovernanceRefusedError) as exc_info:
            if use_async:
                await poller.await_decision("wf", "run", "act")
            else:
                poller.wait_for_decision("wf", "run", "act")
        assert exc_info.value.status_code == status
        assert [s.closed for s in core.streams] == [True]


@pytest.mark.parametrize("use_async", [False, True], ids=["sync", "async"])
class TestOtherStatusesWithABrokenBody:
    async def test_a_failing_close_does_not_hide_the_refusal(self, use_async):
        core = BrokenBodyCore(
            402, httpx.ReadError("reset"), close_error=httpx.CloseError("already gone")
        )
        with pytest.raises(GovernanceRefusedError):
            await evaluate(make_client(core), {"x": 1}, use_async=use_async)
        assert len(core.streams) == 1

    @pytest.mark.parametrize("status", [200, 503])
    async def test_is_an_outage(self, use_async, status):
        core, fallbacks = BrokenBodyCore(status, httpx.ReadError("reset")), []
        result = await evaluate(
            make_client(core, on_fallback=fallbacks.append), {"x": 1}, use_async=use_async
        )
        assert result.fallback_used is True
        assert fallbacks == [result]
        assert [s.closed for s in core.streams] == [True] * client_module._EVALUATE_MAX_ATTEMPTS

    @pytest.mark.parametrize("status", [200, 503])
    async def test_is_never_an_allow_under_fail_closed(self, use_async, status):
        # A COMPLETE allow body whose read then breaks is still not a verdict.
        core = BrokenBodyCore(
            status, httpx.RemoteProtocolError("peer closed"), partial=b'{"verdict": "allow"}'
        )
        with pytest.raises(GovernanceAPIError):
            await evaluate(
                make_client(core, on_api_error="fail_closed"), {"x": 1}, use_async=use_async
            )

    async def test_approval_poll_stays_pending(self, use_async):
        core = BrokenBodyCore(
            200, httpx.ReadError("reset"), partial=b'{"action": "allow"}'
        )
        client = make_client(core)
        args = ("wf", "run", "act")
        assert (
            await client.apoll_approval(*args) if use_async else client.poll_approval(*args)
        ) is None
        assert core.streams[0].closed


# ── A retry repeats the event as it was when evaluate was called ──────────


class IdempotentCore:
    """Loses the first answer, then behaves like Core: the original BLOCK for
    the same body under the same key, 409 for a different one. The caller's
    payload changes while the client is waiting to retry."""

    def __init__(self, payload):
        self.payload = payload
        self.requests: list[httpx.Request] = []

    def __call__(self, request):
        self.requests.append(request)
        if len(self.requests) == 1:
            self.payload["activity_input"][0]["amount"] = 999
            self.payload["late"] = True
            raise httpx.ReadError("answer lost")
        if request.content != self.requests[0].content:
            return httpx.Response(409, json={"message": "body mismatch"})
        return httpx.Response(200, json={"verdict": "block", "reason": "original"})


class WorkloadIdempotentCore(WorkloadServer):
    def __init__(self, core):
        super().__init__()
        self.core = core

    def __call__(self, request):
        if request.url.path.endswith("/governance/evaluate"):
            return self.core(request)
        return super().__call__(request)


def _assertion_claims(request):
    segment = request.headers["X-OpenBox-Agent-Assertion"].split(".")[1]
    return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


@pytest.mark.parametrize("use_async", [False, True], ids=["sync", "async"])
@pytest.mark.parametrize("version", ["v1-unsigned", "v1-did", "v2", "v3"])
async def test_a_mutated_payload_retries_with_identical_bytes(version, use_async):
    payload = {"event_type": "ActivityStarted", "activity_input": [{"amount": 1}]}
    original = copy.deepcopy(payload)
    core = IdempotentCore(payload)
    if version == "v3":
        transport = httpx.MockTransport(WorkloadIdempotentCore(core))
        client = EvaluationClient(
            "https://core.example.test",
            "obx_test_abc",
            workload_private_key=PRIVATE_KEY,
            transport=transport,
            async_transport=transport,
        )
    else:
        identity = {"v1-did": make_did_identity, "v2": make_okta_identity}.get(version)
        client = make_client(core, identity=identity() if identity else None)

    result = await evaluate(client, payload, use_async=use_async)

    assert (result.verdict, result.reason) == (Verdict.BLOCK, "original")
    first, second = core.requests
    assert first.url.path == second.url.path == f"/api/{version[:2]}/governance/evaluate"
    assert first.content == second.content
    assert json.loads(first.content) == original
    for header in ("Idempotency-Key", "X-Request-ID"):
        assert first.headers[header] == second.headers[header]
    digest = hashlib.sha256(first.content).hexdigest()
    if version == "v1-did":
        for header in ("X-OpenBox-Agent-Nonce", "X-OpenBox-Agent-Signature"):
            assert first.headers[header] != second.headers[header]
        assert second.headers["X-OpenBox-Body-SHA256"] == digest
    if version == "v2":
        assert _assertion_claims(first)["jti"] != _assertion_claims(second)["jti"]


# ── on_fallback: only a fail-open the SDK decided ─────────────────────────


@pytest.mark.parametrize("use_async", [False, True], ids=["sync", "async"])
class TestOnFallbackIsLocalOnly:
    @pytest.mark.parametrize("on_api_error", MODES)
    @pytest.mark.parametrize("verdict", ["block", "allow"])
    async def test_core_reporting_its_own_fallback_does_not_notify(
        self, use_async, on_api_error, verdict
    ):
        fallbacks = []
        client = make_client(
            lambda _r: httpx.Response(200, json={"verdict": verdict, "fallback_used": True}),
            on_api_error=on_api_error,
            on_fallback=fallbacks.append,
        )
        result = await evaluate(client, {"x": 1}, use_async=use_async)
        assert result.verdict is Verdict(verdict)
        assert result.fallback_used is True  # still readable
        assert fallbacks == []

    @pytest.mark.parametrize("status", [None, 503, 409])
    async def test_a_local_fail_open_notifies_exactly_once(self, use_async, status):
        fallbacks = []

        def handler(_request):
            if status is None:
                raise httpx.ConnectError("down")
            return httpx.Response(status)

        client = make_client(handler, on_fallback=fallbacks.append)
        result = await evaluate(client, {"x": 1}, use_async=use_async)
        assert result.verdict is Verdict.ALLOW
        assert result.fallback_used is True
        assert fallbacks == [result]
