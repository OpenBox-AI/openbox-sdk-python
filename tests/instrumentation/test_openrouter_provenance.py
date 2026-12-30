"""OpenRouter routing provenance — record shaping, scheduling and the session drain."""

import contextlib
import json
import logging
import os
import queue
import signal
import threading
import time
from concurrent.futures import Future
from types import SimpleNamespace

import httpx
import pytest

from openbox_core import client as client_module
from openbox_core.client import EvaluationClient
from openbox_core.config import InstrumentationConfig, OpenBoxConfig
from openbox_core.conformance.fake_core import FakeCore
from openbox_core.conformance.hook_preflight import CONFORMANCE_CONTEXT
from openbox_core.conformance.instrumentation import installed_conformance_runtime
from openbox_core.context import ContextStore, activity_scope
from openbox_core.contracts.context import ActivityContext
from openbox_core.contracts.otel_spans import HookType
from openbox_core.errors import GovernanceAPIError, GovernanceBlockedError
from openbox_core.hooks.preflight import HookRuntime
from openbox_core.instrumentation import openrouter_provenance as prov
from openbox_core.runtime import OpenBoxRuntime

GEN_ID = "gen-1761-abcDEF_01"
REQUEST_BODY = json.dumps(
    {
        "model": "openai/gpt-4o-mini",
        "provider": {"only": ["openai"], "order": ["openai", "azure"], "allow_fallbacks": False},
    }
)
RESPONSE_BODY = json.dumps(
    {
        "id": GEN_ID,
        "provider": "OpenAI",
        "model": "openai/gpt-4o-mini-2024-07-18",
        "choices": [{"finish_reason": "stop", "message": {"content": "hi"}}],
        "usage": {
            "prompt_tokens": 12,
            "completion_tokens": 3,
            "cost": 0.0001,
            "is_byok": False,
            "cost_details": {"upstream_inference_cost": 0.00008},
        },
    }
)
GENERATION_RECORD = {
    "data": {
        "id": GEN_ID,
        "provider_name": "OpenAI",
        "model": "openai/gpt-4o-mini-2024-07-18",
        "data_region": "global",
        "total_cost": 0.0001,
        "upstream_inference_cost": 0.00008,
        "tokens_prompt": 12,
        "tokens_completion": 3,
        "latency": 640,
        "finish_reason": "stop",
        "is_byok": False,
        "provider_responses": [
            {"provider_name": "Azure", "status": 429, "latency": 90},
            {"provider_name": "OpenAI", "status": 200, "latency": 550},
        ],
    }
}
CONTEXT = ActivityContext(
    workflow_id="wf-1",
    run_id="run-1",
    workflow_type="support-agent",
    task_queue="q",
    activity_id="act-1",
    activity_type="llm_call",
)


def _request(url="https://openrouter.ai/api/v1/chat/completions", authorization="Bearer sk-or-test"):
    headers = {"authorization": authorization} if authorization else {}
    return SimpleNamespace(url=url, headers=headers)


def _runtime(**instrumentation):
    """The part of a HookRuntime that scheduling reads; provenance on unless overridden."""
    toggles = {"openrouter_provenance_enabled": True, **instrumentation}
    config = OpenBoxConfig(instrumentation=InstrumentationConfig(**toggles))
    return SimpleNamespace(_runtime=SimpleNamespace(config=config))


class _RecordingRuntime:
    def __init__(self):
        self._store = None
        self.calls = []

    def completed(self, span, *, hook_type, fields):
        self.calls.append({"span": span, "hook_type": hook_type, "fields": fields})


@pytest.fixture
def captured(monkeypatch):
    """Run the attestation inline and record what reaches the runtime."""
    runtime = _RecordingRuntime()
    monkeypatch.setattr(prov, "activity_scope", lambda *_a, **_k: _NullScope())
    return runtime


class _NullScope:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class TestRecordShaping:
    def test_generation_id_from_json_and_sse(self):
        assert prov.extract_generation_id(RESPONSE_BODY) == GEN_ID
        sse = f'data: {{"id":"{GEN_ID}","choices":[]}}\n\ndata: [DONE]\n'
        assert prov.extract_generation_id(sse) == GEN_ID
        assert prov.extract_generation_id('{"id":"chatcmpl-1"}') is None
        assert prov.extract_generation_id(None) is None

    def test_requested_routing(self):
        assert prov.extract_requested_routing(REQUEST_BODY) == {
            "model": "openai/gpt-4o-mini",
            "only": ["openai"],
            "order": ["openai", "azure"],
            "allow_fallbacks": False,
        }
        assert prov.extract_requested_routing("not json") == {}

    def test_honored_checks(self):
        requested = prov.extract_requested_routing(REQUEST_BODY)
        assert prov.is_routing_honored("OpenAI", requested) is True
        assert prov.is_routing_honored("Azure", requested) is False
        assert prov.is_routing_honored("OpenAI", {}) is None
        assert prov.is_model_honored("openai/gpt-4o-mini-2024-07-18", requested) is True
        assert prov.is_model_honored("mistralai/mistral-large", requested) is False
        assert prov.is_model_honored("openai/gpt-4o", {"model": "openrouter/auto"}) is None

    @pytest.mark.parametrize(
        ("asked", "served", "honored"),
        [
            ("openai/gpt-4o", "openai/gpt-4o", True),
            ("openai/gpt-4o:free", "OpenAI/GPT-4o", True),
            ("openai/gpt-4o", "openai/gpt-4o-2024-08-06", True),
            ("openai/gpt-4", "openai/gpt-4-0613", True),
            ("openai/gpt-4o", "openai/gpt-4o-mini", False),
            ("openai/gpt-4o", "openai/gpt-4o-mini-2024-07-18", False),
            ("openai/gpt-4", "openai/gpt-4-turbo", False),
            ("openai/gpt-4", "openai/gpt-4-turbo-2024-04-09", False),
            ("openai/gpt-4", "openai/gpt-4-0613-preview", False),
            ("openai/gpt-4.1", "openai/gpt-4x1", False),
        ],
    )
    def test_model_honored_accepts_only_a_dated_snapshot(self, asked, served, honored):
        assert prov.is_model_honored(served, {"model": asked}) is honored
        # The same rule applies to the caller's own fallback chain.
        requested = {"model": "mistralai/mistral-large", "models": [asked]}
        assert prov.is_model_honored(served, requested) is honored

    def test_generation_record_attributes(self):
        requested = prov.extract_requested_routing(REQUEST_BODY)
        attrs = prov.provenance_attributes(
            prov.normalize_generation_record(GEN_ID, GENERATION_RECORD, requested)
        )
        assert attrs["gen_ai.generation.id"] == GEN_ID
        assert attrs["gen_ai.upstream.provider"] == "OpenAI"
        assert attrs["gen_ai.upstream.data_region"] == "global"
        assert attrs["gen_ai.upstream.latency_ms"] == 640
        assert attrs["gen_ai.routing.fallback_attempts"] == 2
        assert attrs["gen_ai.routing.providers_tried"] == ["Azure", "OpenAI"]
        assert attrs["openbox.routing.honored"] is True
        assert attrs["openbox.routing.allow_fallbacks"] is False
        assert attrs["openbox.model.honored"] is True

    def test_response_record_leaves_record_only_fields_out(self):
        attrs = prov.provenance_attributes(
            prov.record_from_response(GEN_ID, RESPONSE_BODY, prov.extract_requested_routing(REQUEST_BODY))
        )
        assert attrs["gen_ai.upstream.provider"] == "OpenAI"
        assert attrs["gen_ai.usage.total_cost"] == 0.0001
        assert attrs["gen_ai.usage.upstream_cost"] == 0.00008
        assert attrs["gen_ai.usage.tokens_prompt"] == 12
        assert attrs["gen_ai.response.finish_reason"] == "stop"
        assert attrs["gen_ai.upstream.is_byok"] is False
        for absent in ("gen_ai.upstream.data_region", "gen_ai.upstream.latency_ms", "gen_ai.routing.attempts"):
            assert absent not in attrs
        assert None not in attrs.values()

    def test_response_record_from_sse_stream(self):
        sse = "\n".join(
            [
                f'data: {{"id":"{GEN_ID}","provider":"OpenAI","model":"openai/gpt-4o-mini","choices":[]}}',
                f'data: {{"id":"{GEN_ID}","choices":[{{"finish_reason":"tool_calls"}}],'
                '"usage":{"prompt_tokens":5,"completion_tokens":2,"cost":0.00002}}',
                "data: [DONE]",
            ]
        )
        record = prov.record_from_response(GEN_ID, sse, {})
        assert record["provider"] == "OpenAI"
        assert record["finish_reason"] == "tool_calls"
        assert record["tokens_completion"] == 2


def _attest(runtime, from_response=None):
    prov._attest(
        runtime, CONTEXT, None, GEN_ID, "Bearer k", "https://openrouter.ai", {}, from_response,
        time.monotonic() + 5,
    )


class TestAttest:
    def test_prefers_the_generation_record(self, captured, monkeypatch):
        monkeypatch.setattr(prov, "_fetch_generation_record", lambda *_a: (GENERATION_RECORD, "found"))
        _attest(captured)
        (call,) = captured.calls
        assert call["hook_type"] is HookType.LLM_PROVENANCE
        assert call["fields"]["attributes"]["gen_ai.upstream.data_region"] == "global"
        assert call["fields"]["duration_ns"] == 640_000_000
        assert call["fields"]["name"] == "served by OpenAI (openai/gpt-4o-mini-2024-07-18)"

    def test_falls_back_to_the_response_when_the_record_is_late(self, captured, monkeypatch):
        monkeypatch.setattr(prov, "_fetch_generation_record", lambda *_a: (None, "late"))
        _attest(captured, prov.record_from_response(GEN_ID, RESPONSE_BODY, {}))
        (call,) = captured.calls
        attrs = call["fields"]["attributes"]
        assert attrs["gen_ai.generation.id"] == GEN_ID
        assert attrs["gen_ai.upstream.provider"] == "OpenAI"
        assert "gen_ai.upstream.data_region" not in attrs
        assert call["fields"]["duration_ns"] is None

    def test_sends_nothing_without_either_source(self, captured, monkeypatch):
        monkeypatch.setattr(prov, "_fetch_generation_record", lambda *_a: (None, "late"))
        _attest(captured)
        assert captured.calls == []


class TestUndeliveredSpan:
    """Core refusing or missing the provenance span blocks and allows nothing."""

    def _send(self, monkeypatch, status, on_api_error):
        monkeypatch.setattr(prov, "_fetch_generation_record", lambda *_a: (GENERATION_RECORD, "found"))
        monkeypatch.setattr(client_module, "_RETRY_BACKOFF_SECONDS", 0.001)
        fallbacks, requests = [], []

        def core(request):
            requests.append(request)
            return httpx.Response(status, json={"message": "no"})

        client = EvaluationClient(
            "https://core.test",
            "obx_test_abc",
            on_api_error=on_api_error,
            on_fallback=fallbacks.append,
            transport=httpx.MockTransport(core),
        )
        config = OpenBoxConfig(api_url="https://core.test", api_key="obx_test_abc")
        store = ContextStore()
        _attest(HookRuntime(OpenBoxRuntime(config, client=client, context_store=store)))
        assert requests  # the span did go out
        assert not store.is_activity_aborted(CONTEXT.workflow_id, CONTEXT.activity_id)
        return client, fallbacks

    @pytest.mark.parametrize("on_api_error", ["fail_open", "fail_closed"])
    @pytest.mark.parametrize("status", [402, 503])
    def test_is_a_warning_not_a_governance_error(self, monkeypatch, caplog, status, on_api_error):
        client, fallbacks = self._send(monkeypatch, status, on_api_error)
        assert [r for r in caplog.records if r.levelno >= logging.ERROR] == []
        assert "telemetry not delivered" in caplog.text
        assert "action blocked" not in caplog.text
        assert "action allowed" not in caplog.text
        assert fallbacks == []

        # A real action on the same client is still reported loudly.
        caplog.clear()
        with contextlib.suppress(GovernanceBlockedError, GovernanceAPIError):
            client.evaluate({"x": 1})
        assert [r for r in caplog.records if r.levelno == logging.ERROR]


def _fake_openrouter(monkeypatch, status: int, seen: list | None = None):
    """Route the lookup's httpx.Client to a canned OpenRouter answer."""
    real_client = httpx.Client

    def handler(request):
        if seen is not None:
            seen.append(request)
        return httpx.Response(status, json=GENERATION_RECORD if status == 200 else {"error": "x"})

    monkeypatch.setattr(httpx, "Client", lambda **kw: real_client(transport=httpx.MockTransport(handler), **kw))


class TestLookup:
    def test_found(self, monkeypatch):
        _fake_openrouter(monkeypatch, 200)
        raw, outcome = prov._fetch_generation_record(GEN_ID, "Bearer k", "https://openrouter.ai", time.monotonic() + 5)
        assert outcome == "found"
        assert raw == GENERATION_RECORD

    def test_rejected_key_is_logged_with_its_status(self, monkeypatch, caplog):
        _fake_openrouter(monkeypatch, 401)
        with caplog.at_level(logging.WARNING, logger=prov.logger.name):
            raw, outcome = prov._fetch_generation_record(
                GEN_ID, "Bearer k", "https://openrouter.ai", time.monotonic() + 5
            )
        assert (raw, outcome) == (None, "rejected")
        assert "HTTP 401" in caplog.text

    def test_rejected_is_not_reported_as_late(self, captured, monkeypatch, caplog):
        _fake_openrouter(monkeypatch, 403)
        with caplog.at_level(logging.INFO, logger=prov.logger.name):
            _attest(captured, prov.record_from_response(GEN_ID, RESPONSE_BODY, {}))
        assert "HTTP 403" in caplog.text
        assert "not published in time" not in caplog.text
        assert len(captured.calls) == 1  # the response's own provenance still goes out

    def test_lookup_stays_inside_its_budget(self, monkeypatch):
        seen = []
        _fake_openrouter(monkeypatch, 404, seen)
        started = time.monotonic()
        raw, outcome = prov._fetch_generation_record(GEN_ID, "Bearer k", "https://openrouter.ai", started + 1.0)
        assert (raw, outcome) == (None, "late")
        assert time.monotonic() - started < 1.0
        assert len(seen) == 2  # attempts at 0 s and 0.5 s; the 1 s pause would pass the deadline

    def test_spent_budget_makes_no_request(self, monkeypatch):
        seen = []
        _fake_openrouter(monkeypatch, 200, seen)
        assert prov._fetch_generation_record(GEN_ID, "Bearer k", "https://openrouter.ai", time.monotonic() - 1) == (
            None,
            "late",
        )
        assert seen == []

    def test_drain_outlasts_the_lookup_budget(self):
        assert prov.DRAIN_TIMEOUT_SECONDS > prov.LOOKUP_BUDGET_SECONDS


class TestSchedule:
    @pytest.fixture
    def attested(self, monkeypatch):
        calls = []
        monkeypatch.setattr(prov, "_attest", lambda *args: calls.append(args))
        return calls

    def _schedule(self, *, runtime=None, request=None, context=CONTEXT, response=RESPONSE_BODY):
        prov.schedule_openrouter_provenance(
            runtime or _runtime(), context, None, request or _request(), REQUEST_BODY, response
        )
        prov.drain_openrouter_provenance(timeout=5)

    def test_schedules_for_a_governed_openrouter_call(self, attested):
        self._schedule()
        (args,) = attested
        assert args[3] == GEN_ID
        assert args[4] == "Bearer sk-or-test"
        assert args[5] == "https://openrouter.ai"
        assert args[7]["provider"] == "OpenAI"
        assert 0 < args[8] - time.monotonic() <= prov.LOOKUP_BUDGET_SECONDS

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"request": _request(url="https://api.openai.com/v1/chat/completions")},
            {"request": _request(url=f"https://openrouter.ai/api/v1/generation?id={GEN_ID}")},
            {"request": _request(authorization=None)},
            {"context": None},
            {"context": ActivityContext(workflow_id="wf", run_id="r", workflow_type="t", task_queue="q")},
            {"response": '{"id":"chatcmpl-1"}'},
        ],
        ids=["other-host", "generation-lookup", "no-key", "no-context", "no-activity", "no-gen-id"],
    )
    def test_skips(self, attested, kwargs):
        self._schedule(**kwargs)
        assert attested == []

    @pytest.mark.parametrize(
        ("config", "env", "sent"),
        [
            (None, None, False),
            (None, "", False),
            (None, "false", False),
            (None, "true", True),
            (None, " ON ", True),
            (True, "false", True),
            (False, "true", False),
        ],
    )
    def test_is_opt_in(self, attested, monkeypatch, config, env, sent):
        monkeypatch.delenv("OPENBOX_OPENROUTER_PROVENANCE", raising=False)
        if env is not None:
            monkeypatch.setenv("OPENBOX_OPENROUTER_PROVENANCE", env)
        self._schedule(runtime=_runtime(openrouter_provenance_enabled=config))
        assert bool(attested) is sent

    def test_no_lookup_when_completed_telemetry_is_off(self, attested):
        # The span would be dropped, so the customer's key must not be sent either.
        self._schedule(runtime=_runtime(completed_telemetry_enabled=False))
        assert attested == []

    def test_attest_errors_never_raise(self, monkeypatch):
        def boom(*_args):
            raise RuntimeError("lookup exploded")

        monkeypatch.setattr(prov, "_attest", boom)
        self._schedule()
        assert not prov._pending


@pytest.mark.parametrize("asynchronous", [False, True], ids=["sync", "async"])
async def test_malformed_200_never_breaks_the_model_call(asynchronous, monkeypatch, caplog):
    monkeypatch.setattr(prov, "_attest", lambda *_a: None)
    body = {"id": GEN_ID, "provider": "OpenAI", "choices": 7}
    transport = httpx.MockTransport(lambda _request: httpx.Response(200, json=body))
    url = "https://openrouter.ai/api/v1/chat/completions"
    headers = {"authorization": "Bearer sk-or-test"}
    store = ContextStore()
    with installed_conformance_runtime(
        FakeCore(), store=store, file_enabled=False, openrouter_provenance_enabled=True
    ):
        with activity_scope(CONFORMANCE_CONTEXT, store=store):
            if asynchronous:
                async with httpx.AsyncClient(transport=transport) as client:
                    response = await client.post(url, json={}, headers=headers)
            else:
                with httpx.Client(transport=transport) as client:
                    response = client.post(url, json={}, headers=headers)
    assert response.json() == body
    assert "routing provenance could not be scheduled" in caplog.text


class TestSessionDrain:
    def test_closing_events_wait_for_pending_lookups(self, monkeypatch):
        release = threading.Event()
        finished = []

        def slow_attest(*_args):
            release.wait(5)
            finished.append(True)

        monkeypatch.setattr(prov, "_attest", slow_attest)
        prov.schedule_openrouter_provenance(_runtime(), CONTEXT, None, _request(), REQUEST_BODY, RESPONSE_BODY)
        threading.Timer(0.2, release.set).start()

        client_module._drain_provenance({"workflow_id": CONTEXT.workflow_id, "run_id": CONTEXT.run_id})
        assert finished == [True]

    def test_closing_one_session_does_not_wait_for_another(self, monkeypatch):
        release = threading.Event()
        monkeypatch.setattr(prov, "_attest", lambda *_a: release.wait(5))
        prov.schedule_openrouter_provenance(_runtime(), CONTEXT, None, _request(), REQUEST_BODY, RESPONSE_BODY)
        try:
            started = time.monotonic()
            client_module._drain_provenance({"workflow_id": "other-wf", "run_id": "other-run"})
            assert time.monotonic() - started < 0.5
        finally:
            release.set()
            prov.drain_openrouter_provenance(timeout=5)
        assert not prov._pending

    def test_worker_pool_is_bounded_and_daemon(self, monkeypatch):
        release = threading.Event()
        monkeypatch.setattr(prov, "_attest", lambda *_a: release.wait(5))
        for _ in range(prov._MAX_WORKERS * 3):
            prov.schedule_openrouter_provenance(_runtime(), CONTEXT, None, _request(), REQUEST_BODY, RESPONSE_BODY)
        try:
            assert len(prov._workers) <= prov._MAX_WORKERS
            assert all(worker.daemon for worker in prov._workers)
        finally:
            release.set()
            prov.drain_openrouter_provenance(timeout=10)
        assert not prov._pending

    def test_reset_after_fork_starts_empty(self, monkeypatch):
        # What a forked child inherits: a full pool of dead workers, the
        # parent's lookups, and a lock another thread may have held.
        held = threading.Lock()
        held.acquire()
        inherited = queue.SimpleQueue()
        inherited.put(object())
        monkeypatch.setattr(prov, "_pending", {("wf-1", "run-1"): {Future()}})
        monkeypatch.setattr(prov, "_pending_lock", held)
        monkeypatch.setattr(prov, "_work", inherited)
        monkeypatch.setattr(prov, "_workers", [threading.Thread()] * prov._MAX_WORKERS)
        done = threading.Event()
        monkeypatch.setattr(prov, "_attest", lambda *_a: done.set())

        prov._reset_after_fork()

        assert (prov._pending, prov._workers, prov._work.empty()) == ({}, [], True)
        prov.schedule_openrouter_provenance(_runtime(), CONTEXT, None, _request(), REQUEST_BODY, RESPONSE_BODY)
        assert done.wait(5)
        prov.drain_openrouter_provenance(timeout=5)
        assert not prov._pending

    @pytest.mark.skipif(not hasattr(os, "fork"), reason="needs os.fork")
    @pytest.mark.filterwarnings("ignore:This process .* is multi-threaded:DeprecationWarning")
    def test_lookups_run_in_a_forked_child(self, monkeypatch):
        def schedule():
            prov.schedule_openrouter_provenance(
                _runtime(), CONTEXT, None, _request(), REQUEST_BODY, RESPONSE_BODY
            )

        ran = []
        release = threading.Event()
        monkeypatch.setattr(prov, "_attest", lambda *_a: release.wait(20))
        for _ in range(prov._MAX_WORKERS + 1):
            schedule()  # a full pool and a backlog in the parent
        pid = os.fork()
        if pid == 0:  # never return to pytest from here
            status = 1
            try:
                signal.alarm(15)
                prov._attest = lambda *_a: ran.append(True)
                started = time.monotonic()
                schedule()
                prov.drain_openrouter_provenance(CONTEXT.workflow_id, CONTEXT.run_id, timeout=5)
                status = 0 if ran == [True] and time.monotonic() - started < 5 else 2
            finally:
                os._exit(status)
        try:
            _, wait_status = os.waitpid(pid, 0)
        finally:
            release.set()
            prov.drain_openrouter_provenance(timeout=10)
        assert os.waitstatus_to_exitcode(wait_status) == 0
        assert not prov._pending  # the parent's own lookups were not disturbed

    @pytest.mark.parametrize(
        ("event_type", "closes"),
        [("WorkflowCompleted", True), ("WorkflowFailed", True), ("ActivityCompleted", False)],
    )
    def test_which_events_close_the_session(self, event_type, closes):
        assert client_module._closes_session({"event_type": event_type}) is closes
