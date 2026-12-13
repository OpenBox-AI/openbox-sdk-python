"""Core refusals always block; outages retry within the timeout budget, then
follow on_api_error; every fail-open is logged at ERROR and reported through
``on_fallback``.

Refusal contract: plans/261208-staging-bugs/reports/prod-926-refusal-contract.md
(401/402/403 or any body with ``refusal: true`` → block, no retry, no
on_api_error). Uses httpx.MockTransport — requests never leave the process.
"""

from __future__ import annotations

import asyncio
import logging
import sys
import time
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "wire"))
from span_fixtures import TRACE_ID, FakeSpan  # noqa: E402

import openbox_core.client as client_module
from openbox_core.approvals import ApprovalPoller
from openbox_core.client import EvaluationClient
from openbox_core.config import OpenBoxConfig
from openbox_core.conformance.hook_preflight import CONFORMANCE_CONTEXT
from openbox_core.context import ContextStore
from openbox_core.contracts.events import workflow_started
from openbox_core.contracts.otel_spans import HookType
from openbox_core.contracts.results import Verdict
from openbox_core.errors import (
    GovernanceAPIError,
    GovernanceAuthRefusedError,
    GovernanceBlockedError,
    GovernanceRefusedError,
    GovernanceSigningRefusedError,
    OpenBoxAuthError,
    OpenBoxConfigError,
    OpenBoxSigningError,
    classify_refusal,
)
from openbox_core.hooks.preflight import HookRuntime
from openbox_core.hooks.wrappers import run_governed_async, run_governed_sync
from openbox_core.identity import AgentIdentity
from openbox_core.runtime import OpenBoxRuntime

FAIL_OPEN_LOG = "OpenBox governance unavailable — action allowed without policy evaluation (fail_open)"
SEED_B64 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
DID = "did:aip:12345678-1234-5678-1234-567812345678"

QUOTA_BODY = {
    "code": 402,
    "message": "evaluation limit reached (1000/1000 this month). Visit Billing to activate your plan.",
    "refusal": True,
    "refusal_reason": "EVALUATION_CAP_REACHED",
    "error": "quota_exceeded",
    "current": 1000,
    "limit": 1000,
    "upgrade_url": "https://platform.openbox.ai/billing",
}

REFUSALS = [
    pytest.param(402, QUOTA_BODY, "EVALUATION_CAP_REACHED", id="402-quota"),
    pytest.param(
        401,
        {"code": 401, "message": "invalid token or agent identity", "refusal": True,
         "refusal_reason": "AUTH_REJECTED"},
        "AUTH_REJECTED",
        id="401-auth-rejected",
    ),
    pytest.param(403, None, None, id="403-no-body"),
    pytest.param(
        503,
        {"code": 503, "message": "refused", "refusal": True, "refusal_reason": "LICENSE_INVALID"},
        "LICENSE_INVALID",
        id="503-refusal-flag-wins",
    ),
]


@pytest.fixture(autouse=True)
def _no_backoff_sleep(monkeypatch):
    monkeypatch.setattr(client_module, "_RETRY_BACKOFF_SECONDS", 0.0)


class Recorder:
    """MockTransport handler that replays ``outcomes`` (last one repeats)."""

    def __init__(self, *outcomes):
        self.outcomes = list(outcomes)
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        outcome = self.outcomes[min(len(self.requests), len(self.outcomes)) - 1]
        if isinstance(outcome, Exception):
            raise outcome
        status, body = outcome
        if body is None:
            return httpx.Response(status)
        if isinstance(body, bytes):
            return httpx.Response(status, content=body)
        return httpx.Response(status, json=body)


def make_client(handler, *, on_api_error="fail_open", timeout=30.0, **kw) -> EvaluationClient:
    transport = httpx.MockTransport(handler)
    return EvaluationClient(
        "https://core.test",
        "obx_test_abc",
        on_api_error=on_api_error,
        timeout_seconds=timeout,
        transport=transport,
        async_transport=transport,
        **kw,
    )


# ── Refusal: always block, never retried, on_api_error ignored ────────────


@pytest.mark.parametrize("on_api_error", ["fail_open", "fail_closed"])
@pytest.mark.parametrize(("status", "body", "refusal_reason"), REFUSALS)
class TestRefusalAlwaysBlocks:
    def test_evaluate_raises_once(self, status, body, refusal_reason, on_api_error):
        core = Recorder((status, body))
        with pytest.raises(GovernanceRefusedError) as exc_info:
            make_client(core, on_api_error=on_api_error).evaluate({"x": 1})
        err = exc_info.value
        assert isinstance(err, GovernanceBlockedError)
        assert err.verdict is Verdict.BLOCK
        assert err.status_code == status
        assert err.refusal_reason == refusal_reason
        assert len(core.requests) == 1  # never retried

    async def test_aevaluate_raises_once(self, status, body, refusal_reason, on_api_error):
        core = Recorder((status, body))
        with pytest.raises(GovernanceRefusedError):
            await make_client(core, on_api_error=on_api_error).aevaluate({"x": 1})
        assert len(core.requests) == 1


def test_refusal_message_carries_core_message_reason_and_upgrade_url():
    with pytest.raises(GovernanceRefusedError) as exc_info:
        make_client(Recorder((402, QUOTA_BODY))).evaluate({"x": 1})
    err = exc_info.value
    assert "HTTP 402, EVALUATION_CAP_REACHED" in str(err)
    assert "evaluation limit reached (1000/1000 this month)" in str(err)
    assert "https://platform.openbox.ai/billing" in str(err)
    assert err.upgrade_url == "https://platform.openbox.ai/billing"


def test_refusal_on_non_json_body_still_blocks_by_status():
    with pytest.raises(GovernanceRefusedError) as exc_info:
        make_client(Recorder((402, b"<html>Payment Required</html>"))).evaluate({"x": 1})
    assert exc_info.value.status_code == 402
    assert exc_info.value.refusal_reason is None


def test_reason_field_never_classifies():
    """The licence 402 carries a lowercase ``reason``; only refusal_reason counts."""
    body = {"code": 400, "message": "bad", "reason": "tenant_mismatch"}
    assert classify_refusal(400, httpx.Response(400, json=body).content) is None


@pytest.mark.parametrize("status", [401, 402, 403])
def test_approval_poll_refusal_raises_not_pending(status):
    core = Recorder((status, {"code": status, "message": "no", "refusal": True}))
    poller = ApprovalPoller(make_client(core), poll_interval_seconds=0.0)
    with pytest.raises(GovernanceRefusedError):
        poller.wait_for_decision("wf", "run", "act")
    assert len(core.requests) == 1


# ── The governed action never runs on a refusal (hook + lifecycle paths) ──


def _runtime(client, store) -> OpenBoxRuntime:
    config = OpenBoxConfig(api_url="https://core.test", api_key="obx_test_abc")
    return OpenBoxRuntime(config, client=client, context_store=store)


@pytest.mark.parametrize(("status", "body", "refusal_reason"), REFUSALS)
class TestRefusedActionRunsZeroTimes:
    def test_sync_hook(self, status, body, refusal_reason):
        store, calls = ContextStore(), []
        hooks = HookRuntime(_runtime(make_client(Recorder((status, body))), store))
        store.register_trace(TRACE_ID, CONFORMANCE_CONTEXT)

        with pytest.raises(GovernanceRefusedError) as exc_info:
            run_governed_sync(
                hooks, lambda: calls.append(1), (), {},
                span=FakeSpan(), hook_type=HookType.HTTP_REQUEST,
                started_fields={"http_method": "GET", "http_url": "https://x.example/"},
            )
        assert calls == []
        assert exc_info.value.refusal_reason == refusal_reason
        assert store.is_activity_aborted(
            CONFORMANCE_CONTEXT.workflow_id, CONFORMANCE_CONTEXT.activity_id
        )

    async def test_async_hook(self, status, body, refusal_reason):
        store, calls = ContextStore(), []
        hooks = HookRuntime(_runtime(make_client(Recorder((status, body))), store))
        store.register_trace(TRACE_ID, CONFORMANCE_CONTEXT)

        async def operation():
            calls.append(1)

        with pytest.raises(GovernanceRefusedError):
            await run_governed_async(
                hooks, operation, (), {},
                span=FakeSpan(), hook_type=HookType.HTTP_REQUEST,
                started_fields={"http_method": "GET", "http_url": "https://x.example/"},
            )
        assert calls == []

    def test_lifecycle_routes_through_adapter(self, status, body, refusal_reason):
        runtime = _runtime(make_client(Recorder((status, body))), ContextStore())
        event = workflow_started(workflow_id="wf", run_id="run", workflow_type="Agent")
        with pytest.raises(GovernanceRefusedError) as exc_info:
            runtime.evaluate_lifecycle(event)
        assert exc_info.value.status_code == status

    async def test_async_lifecycle_routes_through_adapter(self, status, body, refusal_reason):
        runtime = _runtime(make_client(Recorder((status, body))), ContextStore())
        event = workflow_started(workflow_id="wf", run_id="run", workflow_type="Agent")
        with pytest.raises(GovernanceRefusedError):
            await runtime.aevaluate_lifecycle(event)


# ── Outage: retried within the budget, then on_api_error ──────────────────


class TestTimeoutRetriedThenFailOpenIsLoud:
    def test_timeout_retried_then_allowed_with_error_log_and_callback(self, caplog):
        core = Recorder(httpx.ReadTimeout("slow"))
        fallbacks = []
        client = make_client(core, on_fallback=fallbacks.append)
        with caplog.at_level(logging.ERROR, logger="openbox_core.client"):
            result = client.evaluate({"x": 1})

        assert len(core.requests) == client_module._EVALUATE_MAX_ATTEMPTS
        assert result.verdict is Verdict.ALLOW
        assert result.fallback_used is True
        assert "ReadTimeout" in result.reason
        errors = [r for r in caplog.records if r.levelno == logging.ERROR]
        assert any(FAIL_OPEN_LOG in r.getMessage() for r in errors)
        assert fallbacks == [result]

    async def test_async_timeout_retried_then_allowed(self, caplog):
        core = Recorder(httpx.ConnectTimeout("slow"))
        with caplog.at_level(logging.ERROR, logger="openbox_core.client"):
            result = await make_client(core).aevaluate({"x": 1})
        assert len(core.requests) == client_module._EVALUATE_MAX_ATTEMPTS
        assert result.fallback_used is True
        assert any(FAIL_OPEN_LOG in r.getMessage() for r in caplog.records)

    def test_timeout_retried_then_fail_closed_raises(self):
        core = Recorder(httpx.ReadTimeout("slow"))
        with pytest.raises(GovernanceAPIError, match="ReadTimeout"):
            make_client(core, on_api_error="fail_closed").evaluate({"x": 1})
        assert len(core.requests) == client_module._EVALUATE_MAX_ATTEMPTS

    def test_timeout_then_success_returns_real_verdict(self):
        core = Recorder(httpx.ReadTimeout("slow"), (200, {"verdict": "block", "reason": "no"}))
        result = make_client(core).evaluate({"x": 1})
        assert result.verdict is Verdict.BLOCK
        assert result.fallback_used is False
        assert len(core.requests) == 2

    def test_retries_share_one_idempotency_key_and_are_resigned(self):
        core = Recorder(httpx.ConnectError("down"), (200, {"verdict": "allow"}))
        identity = AgentIdentity.from_private_key(DID, SEED_B64)
        make_client(core, identity=identity).evaluate({"x": 1})
        first, second = core.requests
        assert first.headers["Idempotency-Key"] == second.headers["Idempotency-Key"]
        assert first.content == second.content  # same body ⇒ Core replays, never 409
        assert first.headers["x-openbox-agent-nonce"] != second.headers["x-openbox-agent-nonce"]

    @pytest.fixture
    def clock(self, monkeypatch):
        """Fake monotonic clock; the handler advances it by the time Core takes."""
        monkeypatch.setattr(client_module, "_RETRY_BACKOFF_SECONDS", 0.2)

        class FakeClock:
            now = 0.0

            def monotonic(self):
                return self.now

            def sleep(self, seconds):
                self.now += seconds

        fake = FakeClock()
        monkeypatch.setattr(client_module, "time", fake)
        return fake

    def test_slow_but_healthy_core_succeeds_on_the_first_attempt(self, clock):
        """The first attempt gets the whole old timeout: a Core answering in
        25 s of a 30 s budget is never cut short or retried."""
        seen = []

        def handler(request):
            seen.append(request.extensions["timeout"]["read"])
            clock.now += 25.0
            return httpx.Response(200, json={"verdict": "block", "reason": "slow but sure"})

        result = make_client(handler, timeout=30.0).evaluate({"x": 1})
        assert result.verdict is Verdict.BLOCK
        assert result.fallback_used is False
        assert seen == [30.0]

    def test_slow_timeout_burns_the_budget_and_is_not_retried(self, clock):
        """A timeout that used the whole budget adds no extra latency."""
        seen = []

        def handler(request):
            seen.append(request.extensions["timeout"]["read"])
            clock.now += request.extensions["timeout"]["read"]
            raise httpx.ReadTimeout("slow")

        result = make_client(handler, timeout=30.0).evaluate({"x": 1})
        assert seen == [30.0]
        assert result.fallback_used is True
        assert clock.now <= 30.0 + 1e-9

    def test_custom_httpx_timeout_is_kept_on_the_first_attempt(self, clock):
        """A client configured with httpx.Timeout(connect=5, read=60) — e.g. a
        subclass overriding _sync/_async — keeps read=60 on the first attempt;
        a retry keeps connect=5 and caps the rest by what is left of the
        configured evaluate timeout (timeout_seconds=30), not of the read."""
        seen = []

        def handler(request):
            seen.append(dict(request.extensions["timeout"]))
            clock.now += 1.0
            if len(seen) == 1:
                raise httpx.ConnectError("refused")
            return httpx.Response(200, json={"verdict": "allow"})

        class LongReadClient(EvaluationClient):
            def _sync(self):
                if self._sync_client is None:
                    self._sync_client = httpx.Client(
                        timeout=httpx.Timeout(30.0, connect=5.0, read=60.0),
                        transport=httpx.MockTransport(handler),
                    )
                return self._sync_client

        result = LongReadClient("https://core.test", "obx_test_abc").evaluate({"x": 1})
        assert result.verdict is Verdict.ALLOW
        first, retry = seen
        assert first == {"connect": 5.0, "read": 60.0, "write": 30.0, "pool": 30.0}
        assert retry["connect"] == 5.0  # the caller's smaller value is kept
        # Capped by the 30 s evaluate budget left, never by the 60 s read.
        assert 25.0 < retry["read"] < 30.0
        assert retry["write"] == retry["read"] and retry["pool"] == retry["read"]

    async def test_async_custom_httpx_timeout_is_kept_on_the_first_attempt(self):
        seen = []

        def handler(request):
            seen.append(dict(request.extensions["timeout"]))
            return httpx.Response(200, json={"verdict": "allow"})

        class LongReadClient(EvaluationClient):
            def _async(self):
                if self._async_client is None:
                    self._async_client = httpx.AsyncClient(
                        timeout=httpx.Timeout(30.0, connect=5.0, read=60.0),
                        transport=httpx.MockTransport(handler),
                    )
                return self._async_client

        await LongReadClient("https://core.test", "obx_test_abc").aevaluate({"x": 1})
        assert seen == [{"connect": 5.0, "read": 60.0, "write": 30.0, "pool": 30.0}]

    def test_no_retry_once_the_budget_is_spent_even_without_backoff(self, clock, monkeypatch):
        monkeypatch.setattr(client_module, "_RETRY_BACKOFF_SECONDS", 0.0)
        calls = []

        def handler(request):
            calls.append(1)
            clock.now += request.extensions["timeout"]["read"]
            raise httpx.ReadTimeout("slow")

        make_client(handler, timeout=30.0).evaluate({"x": 1})
        assert len(calls) == 1

    def test_fast_failures_retry_with_the_budget_that_is_left(self, clock):
        """Connection refused costs little, so retries follow — each one gets
        only what is left, and the total never exceeds timeout_seconds."""
        seen = []

        def handler(request):
            seen.append(request.extensions["timeout"]["read"])
            clock.now += 1.0
            raise httpx.ConnectError("refused")

        result = make_client(handler, timeout=30.0).evaluate({"x": 1})
        assert len(seen) == client_module._EVALUATE_MAX_ATTEMPTS
        assert seen[0] == 30.0
        assert seen[1] < 30.0 and seen[2] < seen[1]
        assert "after 3 attempts" in result.reason
        assert clock.now <= 30.0 + 1e-9

    def test_no_retry_when_budget_cannot_cover_the_backoff(self, monkeypatch):
        monkeypatch.setattr(client_module, "_RETRY_BACKOFF_SECONDS", 5.0)
        core = Recorder(httpx.ConnectError("down"))
        make_client(core, timeout=1.0).evaluate({"x": 1})
        assert len(core.requests) == 1

    def test_sdk_error_while_resigning_a_retry_is_not_an_outage(self, monkeypatch):
        """A signing/config failure on attempt 2 propagates; it never fails open."""
        client = make_client(Recorder(httpx.ConnectError("down")))
        real_prepared, calls = client._prepared, []

        def prepared(*args, **kwargs):
            calls.append(1)
            if len(calls) > 1:
                raise OpenBoxConfigError("key unreadable")
            return real_prepared(*args, **kwargs)

        monkeypatch.setattr(client, "_prepared", prepared)
        with pytest.raises(OpenBoxConfigError):
            client.evaluate({"x": 1})

    def test_non_httpx_error_is_raised_not_allowed(self):
        """Only timeouts/network/5xx are outages; a foreign exception never fails open."""
        core = Recorder(RuntimeError("bug in a transport hook"))
        with pytest.raises(RuntimeError):
            make_client(core).evaluate({"x": 1})
        assert len(core.requests) == 1

    def test_failing_callback_never_changes_the_outcome(self, caplog):
        def boom(_result):
            raise RuntimeError("observer down")

        result = make_client(Recorder(httpx.ConnectError("down")), on_fallback=boom).evaluate(
            {"x": 1}
        )
        assert result.fallback_used is True

    def test_runtime_wires_config_on_fallback(self):
        fallbacks = []
        config = OpenBoxConfig(
            api_url="https://core.test", api_key="obx_test_abc", on_fallback=fallbacks.append
        )
        runtime = OpenBoxRuntime(config)
        assert runtime.client._on_fallback == fallbacks.append


@pytest.mark.parametrize("status", [500, 502, 503, 504])
def test_5xx_retried_then_follows_on_api_error(status, caplog):
    core = Recorder((status, {"code": status, "message": "upstream down"}))
    with caplog.at_level(logging.ERROR, logger="openbox_core.client"):
        result = make_client(core).evaluate({"x": 1})
    assert len(core.requests) == client_module._EVALUATE_MAX_ATTEMPTS
    assert result.fallback_used is True
    assert f"HTTP {status}: upstream down" in result.reason
    assert any(FAIL_OPEN_LOG in r.getMessage() for r in caplog.records)


def test_503_then_success():
    core = Recorder((503, None), (200, {"verdict": "allow"}))
    result = make_client(core).evaluate({"x": 1})
    assert result.fallback_used is False
    assert len(core.requests) == 2


# ── Other 4xx: request errors — not retried, follow on_api_error ─────────


@pytest.mark.parametrize("status", [400, 404, 409, 413, 422])
class TestOtherClientErrors:
    def test_fail_open_not_retried_and_logged_at_error(self, status, caplog):
        core = Recorder((status, {"code": status, "message": "invalid event_type"}))
        with caplog.at_level(logging.ERROR, logger="openbox_core.client"):
            result = make_client(core).evaluate({"x": 1})
        assert len(core.requests) == 1
        assert result.verdict is Verdict.ALLOW
        assert result.fallback_used is True
        assert f"HTTP {status}: invalid event_type" in result.reason
        assert any(FAIL_OPEN_LOG in r.getMessage() for r in caplog.records)

    def test_fail_closed_raises(self, status):
        core = Recorder((status, None))
        with pytest.raises(GovernanceAPIError, match=f"HTTP {status}"):
            make_client(core, on_api_error="fail_closed").evaluate({"x": 1})
        assert len(core.requests) == 1


# ── A normal verdict is unchanged ─────────────────────────────────────────


@pytest.mark.parametrize("verdict", ["allow", "constrain", "require_approval", "block", "halt"])
def test_normal_verdict_unchanged(verdict, caplog):
    core = Recorder((200, {"verdict": verdict, "reason": "policy"}))
    with caplog.at_level(logging.ERROR, logger="openbox_core.client"):
        result = make_client(core).evaluate({"x": 1})
    assert result.verdict.value == verdict
    assert result.fallback_used is False
    assert len(core.requests) == 1
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR]


# ── Backward compatibility: a 401/403 is still the 1.4.0 auth error ──────
# Published framework SDKs float on this package and catch OpenBoxAuthError /
# OpenBoxConfigError on 401/403 (LangGraph 1.2.0's catch-all fails OPEN on any
# other exception). The refusal must stay catchable as the old classes.


@pytest.mark.parametrize("status", [401, 403])
class TestAuthRefusalIsStillTheOldAuthError:
    def test_evaluate(self, status):
        body = {"code": status, "message": "no", "refusal": True, "refusal_reason": "AUTH_REJECTED"}
        with pytest.raises(OpenBoxAuthError) as exc_info:
            make_client(Recorder((status, body))).evaluate({"x": 1})
        err = exc_info.value
        assert isinstance(err, OpenBoxConfigError)
        assert isinstance(err, GovernanceRefusedError)
        assert isinstance(err, GovernanceAuthRefusedError)
        assert err.refusal_reason == "AUTH_REJECTED"
        assert err.status_code == status
        assert err.verdict is Verdict.BLOCK

    async def test_approval_poll(self, status):
        with pytest.raises(OpenBoxAuthError) as exc_info:
            await make_client(Recorder((status, None))).apoll_approval("wf", "run", "act")
        assert isinstance(exc_info.value, GovernanceRefusedError)

    def test_survives_the_adapter_round_trip(self, status):
        """Runtime → to_result → adapter _raise_stop → from_result keeps the class."""
        runtime = _runtime(make_client(Recorder((status, None))), ContextStore())
        event = workflow_started(workflow_id="wf", run_id="run", workflow_type="Agent")
        with pytest.raises(OpenBoxAuthError) as exc_info:
            runtime.evaluate_lifecycle(event)
        assert isinstance(exc_info.value, GovernanceRefusedError)

    def test_signing_reason_code_survives_the_round_trip(self, status):
        refusal = classify_refusal(status, None, signing_reason_code="proof_replayed")
        again = GovernanceRefusedError.from_result(refusal.to_result())
        for err in (refusal, again):
            assert isinstance(err, GovernanceSigningRefusedError)
            assert isinstance(err, OpenBoxSigningError)
            assert err.reason_code == "proof_replayed"


@pytest.mark.parametrize("status", [402, 503])
def test_other_refusals_are_not_auth_errors(status):
    body = {"code": status, "message": "no", "refusal": True}
    with pytest.raises(GovernanceRefusedError) as exc_info:
        make_client(Recorder((status, body))).evaluate({"x": 1})
    assert not isinstance(exc_info.value, OpenBoxConfigError)


# ── timeout=None: httpx's "no timeout"; only the attempt limit bounds retries ─


class TestNoTimeout:
    def test_verdict_reaches_the_caller(self):
        seen = []

        def handler(request):
            seen.append(request.extensions.get("timeout"))
            return httpx.Response(200, json={"verdict": "block", "reason": "policy"})

        result = make_client(handler, timeout=None).evaluate({"x": 1})
        assert result.verdict is Verdict.BLOCK  # not a fail-open fallback
        assert seen == [{"connect": None, "read": None, "write": None, "pool": None}]

    async def test_outage_retried_up_to_the_attempt_limit(self):
        core = Recorder(httpx.ConnectError("down"))
        result = await make_client(core, timeout=None).aevaluate({"x": 1})
        assert len(core.requests) == client_module._EVALUATE_MAX_ATTEMPTS
        assert result.fallback_used is True

    def test_public_helper_accepts_none(self):
        sent = []
        response = httpx.Response(200)
        assert client_module.send_with_outage_retry(
            lambda timeout: sent.append(timeout) or response, None
        ) is response
        assert sent == [None]


# ── A malformed 2xx is a contract violation: BLOCK in every mode ─────────


MALFORMED_200 = [
    pytest.param({}, id="empty-object"),
    pytest.param({"status": "ok"}, id="no-verdict"),
    pytest.param({"verdict": None}, id="null-verdict"),
    pytest.param({"verdict": "deny"}, id="unknown-verdict"),
    pytest.param({"verdict": "BLOCKED"}, id="unknown-uppercase"),
    pytest.param({"verdict": 3}, id="numeric-verdict"),
    pytest.param({"action": "monitor"}, id="unknown-action"),
    # Exact values only: no trimming, no case folding, no aliases in ``verdict``.
    pytest.param({"verdict": " block "}, id="padded-block"),
    pytest.param({"verdict": "Block "}, id="mixed-case-padded"),
    pytest.param({"verdict": " halt"}, id="leading-space-halt"),
    pytest.param({"verdict": "Block"}, id="mixed-case"),
    pytest.param({"verdict": "ALLOW"}, id="upper-case"),
    pytest.param({"verdict": "allow\n"}, id="trailing-newline"),
    pytest.param({"verdict": "require-approval"}, id="alias-in-verdict"),
    pytest.param({"verdict": "continue"}, id="legacy-in-verdict"),
    # A null/empty verdict is never sent by any Core: the action fallback is
    # only for a body with no verdict key at all.
    pytest.param({"verdict": None, "action": "continue"}, id="null-verdict-with-action"),
    pytest.param({"verdict": "", "action": "continue"}, id="empty-verdict-with-action"),
    pytest.param({"action": " continue"}, id="padded-legacy-action"),
    pytest.param({"action": "Continue"}, id="mixed-case-legacy-action"),
    # Names that look like members/prototypes, not values.
    pytest.param({"verdict": "__proto__"}, id="proto"),
    pytest.param({"verdict": "constructor"}, id="constructor"),
    pytest.param({"verdict": "toString"}, id="toString"),
    pytest.param({"verdict": "ALLOW_"}, id="enum-name-like"),
    pytest.param({"verdict": "Verdict.ALLOW"}, id="enum-repr"),
    pytest.param([{"verdict": "allow"}], id="not-an-object"),
    pytest.param(b"<html>ok</html>", id="not-json"),
    # A valid verdict next to a malformed side field: the whole body is
    # malformed, so even a valid ALLOW blocks (never a raw AttributeError).
    pytest.param({"verdict": "block", "guardrails_result": [1]}, id="block-guardrails-list"),
    pytest.param({"verdict": "halt", "guardrails_result": "x"}, id="halt-guardrails-str"),
    pytest.param({"verdict": "allow", "guardrails_result": 5}, id="allow-guardrails-int"),
]


@pytest.mark.parametrize("on_api_error", ["fail_open", "fail_closed"])
@pytest.mark.parametrize("body", MALFORMED_200)
class TestMalformed200Blocks:
    def test_evaluate(self, body, on_api_error, caplog):
        core, fallbacks = Recorder((200, body)), []
        client = make_client(core, on_api_error=on_api_error, on_fallback=fallbacks.append)
        with caplog.at_level(logging.ERROR, logger="openbox_core.client"):
            result = client.evaluate({"x": 1})
        assert result.verdict is Verdict.BLOCK
        assert result.fallback_used is False
        assert result.raw["verdict"] == "block"  # a raw-rebuilding caller still blocks
        assert fallbacks == []  # a contract violation is not a fail-open
        assert len(core.requests) == 1
        assert any("contract violation" in r.getMessage() for r in caplog.records
                   if r.levelno == logging.ERROR)

    async def test_aevaluate(self, body, on_api_error):
        result = await make_client(Recorder((200, body)), on_api_error=on_api_error).aevaluate(
            {"x": 1}
        )
        assert result.verdict is Verdict.BLOCK


@pytest.mark.parametrize(
    ("body", "verdict"),
    [
        # A Core older than 2026-01-23 sent only ``action`` (no verdict key).
        ({"action": "continue"}, Verdict.ALLOW),
        ({"action": "stop"}, Verdict.HALT),
        ({"action": "require-approval"}, Verdict.REQUIRE_APPROVAL),
        ({"action": "block"}, Verdict.BLOCK),
        # Today's Core sends both; ``verdict`` wins, ``action`` is ignored.
        ({"verdict": "block", "action": "allow"}, Verdict.BLOCK),
        ({"verdict": "allow", "action": "block"}, Verdict.ALLOW),
    ],
)
def test_exact_verdicts_and_legacy_action(body, verdict):
    assert make_client(Recorder((200, body))).evaluate({"x": 1}).verdict is verdict


@pytest.mark.parametrize("value", ["allow", "constrain", "require_approval", "block", "halt"])
def test_the_strict_verdict_is_the_one_returned(value):
    """The returned verdict comes from parse_wire_verdict, never a second
    (lenient) parse that could disagree with it."""
    result = make_client(Recorder((200, {"verdict": value, "action": "allow"}))).evaluate({"x": 1})
    assert result.verdict.value == value
    assert result.raw["verdict"] == value


@pytest.mark.parametrize(
    "answer",
    [{"action": " allow "}, {"action": "Allow"}, {"action": "ALLOW"}, {"verdict": " allow"}],
)
def test_padded_or_mixed_case_approval_answer_stays_pending(answer):
    """The approval poll uses the same exact spelling: a padded or mixed-case
    answer is not a decision, so the approval stays pending (never released)."""
    from openbox_core.contracts.results import ApprovalResult

    result = ApprovalResult.from_dict(answer)
    assert result.verdict is None
    assert result.is_pending()


def test_malformed_200_blocks_the_lifecycle():
    runtime = _runtime(make_client(Recorder((200, {"verdict": "deny"}))), ContextStore())
    event = workflow_started(workflow_id="wf", run_id="run", workflow_type="Agent")
    with pytest.raises(GovernanceBlockedError):
        runtime.evaluate_lifecycle(event)


# ── An async on_fallback runs ─────────────────────────────────────────────


class TestAsyncOnFallback:
    async def test_aevaluate_awaits_it(self):
        seen = []

        async def report(result):
            seen.append(result.reason)

        result = await make_client(Recorder(httpx.ConnectError("down")), on_fallback=report).aevaluate(
            {"x": 1}
        )
        assert seen == [result.reason]

    def test_evaluate_without_a_loop_runs_it_to_completion(self):
        seen = []

        async def report(result):
            await asyncio.sleep(0)
            seen.append(result.fallback_used)

        make_client(Recorder(httpx.ConnectError("down")), on_fallback=report).evaluate({"x": 1})
        assert seen == [True]

    async def test_evaluate_inside_a_loop_schedules_it(self):
        seen = []

        async def report(result):
            seen.append(result.fallback_used)

        make_client(Recorder(httpx.ConnectError("down")), on_fallback=report).evaluate({"x": 1})
        await asyncio.sleep(0.01)
        assert seen == [True]

    async def test_a_failing_async_callback_never_changes_the_outcome(self, caplog):
        async def boom(_result):
            raise RuntimeError("observer down")

        with caplog.at_level(logging.ERROR, logger="openbox_core.client"):
            result = await make_client(
                Recorder(httpx.ConnectError("down")), on_fallback=boom
            ).aevaluate({"x": 1})
        assert result.fallback_used is True
        assert any("on_fallback callback raised" in r.getMessage() for r in caplog.records)


# ── X-Request-ID: Core meters one evaluation per id ───────────────────────


def test_retries_share_one_request_id_by_default():
    core = Recorder(httpx.ConnectError("down"), (200, {"verdict": "allow"}))
    make_client(core).evaluate({"x": 1})
    first, second = core.requests
    assert first.headers["X-Request-ID"] == second.headers["X-Request-ID"]
    assert first.headers["X-Request-ID"] == first.headers["Idempotency-Key"]


async def test_caller_request_id_is_sent_on_every_attempt():
    core = Recorder((503, None), (200, {"verdict": "allow"}))
    await make_client(core).aevaluate({"x": 1}, request_id="stable-id")
    assert [r.headers["X-Request-ID"] for r in core.requests] == ["stable-id", "stable-id"]
    assert core.requests[0].headers["Idempotency-Key"] != "stable-id"



# ── The retry budget is the configured evaluate timeout ──────────────────


class _ReadFloorClient(EvaluationClient):
    """A client whose timeout SHAPE is wider than its evaluate timeout — a
    60 s read floor, as citadel configures — over ``handler``."""

    def __init__(self, handler, **kwargs):
        super().__init__("https://core.test", "obx_test_abc", **kwargs)
        self._handler = handler

    def _shape(self):
        return httpx.Timeout(self._timeout, connect=self._timeout, read=max(self._timeout, 60.0))

    def _sync(self):
        if self._sync_client is None:
            self._sync_client = httpx.Client(
                timeout=self._shape(), transport=httpx.MockTransport(self._handler)
            )
        return self._sync_client

    def _async(self):
        if self._async_client is None:
            self._async_client = httpx.AsyncClient(
                timeout=self._shape(), transport=httpx.MockTransport(self._handler)
            )
        return self._async_client


class TestBudgetIsTheEvaluateTimeout:
    def test_a_read_floor_does_not_widen_the_budget(self, monkeypatch):
        """timeout_seconds=0.5 with a 60 s read floor: a connect timeout that
        used the 0.5 s is not retried — before, the budget was the 60 s read."""

        class FakeClock:
            now = 0.0

            def monotonic(self):
                return self.now

            def sleep(self, seconds):
                self.now += seconds

        clock = FakeClock()
        monkeypatch.setattr(client_module, "time", clock)
        monkeypatch.setattr(client_module, "_RETRY_BACKOFF_SECONDS", 0.2)
        seen = []

        def blackholed(request):
            seen.append(dict(request.extensions["timeout"]))
            clock.now += request.extensions["timeout"]["connect"]
            raise httpx.ConnectTimeout("SYN dropped")

        result = _ReadFloorClient(blackholed, timeout_seconds=0.5).evaluate({"x": 1})
        assert result.fallback_used is True
        assert len(seen) == 1
        assert seen[0]["read"] == 60.0  # the first attempt keeps the full shape

    async def test_async_real_clock(self):
        seen = []

        async def blackholed(request):
            seen.append(1)
            await asyncio.sleep(request.extensions["timeout"]["connect"])
            raise httpx.ConnectTimeout("SYN dropped")

        started = time.monotonic()
        result = await _ReadFloorClient(blackholed, timeout_seconds=0.5).aevaluate({"x": 1})
        assert result.fallback_used is True
        assert len(seen) == 1
        assert time.monotonic() - started < 0.5 + 0.25

    def test_public_helper_takes_the_budget_separately(self, monkeypatch):
        sleeps = []
        monkeypatch.setattr(client_module.time, "sleep", sleeps.append)
        calls = []

        def send(timeout):
            calls.append(timeout)
            raise httpx.ConnectError("refused")

        with pytest.raises(GovernanceAPIError):
            client_module.send_with_outage_retry(
                send, httpx.Timeout(5.0, read=60.0), budget_seconds=None
            )
        assert len(calls) == client_module._EVALUATE_MAX_ATTEMPTS  # no budget: attempts only


# ── A 2xx whose body cannot be decoded is malformed: BLOCK ───────────────


def _undecodable(status):
    """A body that claims gzip but is not (a broken proxy or CDN)."""

    def handler(request):
        return httpx.Response(
            status,
            headers={"Content-Encoding": "gzip"},
            stream=httpx.ByteStream(b'{"verdict": "allow"} not gzip'),
        )

    return handler


@pytest.mark.parametrize("on_api_error", ["fail_open", "fail_closed"])
class TestUndecodableBody:
    def test_2xx_blocks(self, on_api_error, caplog):
        fallbacks = []
        client = make_client(
            _undecodable(200), on_api_error=on_api_error, on_fallback=fallbacks.append
        )
        with caplog.at_level(logging.ERROR, logger="openbox_core.client"):
            result = client.evaluate({"x": 1})
        assert result.verdict is Verdict.BLOCK
        assert result.fallback_used is False
        assert fallbacks == []
        assert any(
            "contract violation" in r.getMessage() and "undecodable" in r.getMessage()
            for r in caplog.records
        )

    async def test_async_2xx_blocks(self, on_api_error):
        result = await make_client(_undecodable(200), on_api_error=on_api_error).aevaluate(
            {"x": 1}
        )
        assert result.verdict is Verdict.BLOCK

    def test_refusal_status_still_refuses(self, on_api_error):
        with pytest.raises(GovernanceRefusedError) as exc_info:
            make_client(_undecodable(402), on_api_error=on_api_error).evaluate({"x": 1})
        assert exc_info.value.status_code == 402


def test_undecodable_5xx_is_still_an_outage():
    calls = []

    def handler(request):
        calls.append(request)
        return _undecodable(503)(request)

    result = make_client(handler).evaluate({"x": 1})
    assert result.fallback_used is True  # fail_open: an outage, retried
    assert len(calls) == client_module._EVALUATE_MAX_ATTEMPTS
