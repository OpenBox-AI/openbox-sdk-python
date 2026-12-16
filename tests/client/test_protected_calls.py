import hashlib
import json

import httpx
import pytest

from openbox_core.client import EvaluationClient
from openbox_core.contracts.results import Verdict
from openbox_core.errors import GovernanceAPIError


@pytest.mark.parametrize(
    "status,body",
    [(s, {"verdict": "allow"}) for s in (302, 400, 402, 409, 429, 500, 503)]
    + [
        (200, b)
        for b in (
            {},
            {"action": "allow"},
            {"verdict": "unknown"},
            {"verdict": "allow", "action": "halt"},
            {"verdict": "allow", "fallback_used": True},
            {"verdict": "allow", "constraints": ["run_in_sandbox"]},
            {"verdict": "constrain", "constraints": [{"kind": "redact"}]},
            {"verdict": "require_approval", "approval_expiration_time": "2001-01-01T00:00:00Z"},
        )
    ],
)
async def test_unverified_decisions_do_not_execute(status, body):
    tool = []
    transport = httpx.MockTransport(lambda req: httpx.Response(status, json=body))
    c = EvaluationClient(
        "https://core.test", "obx_test_f", transport=transport, async_transport=transport
    )
    with pytest.raises(GovernanceAPIError):
        if c.evaluate({}).verdict == Verdict.ALLOW:
            tool.append(1)
    with pytest.raises(GovernanceAPIError):
        if (await c.aevaluate({})).verdict == Verdict.ALLOW:
            tool.append(1)
    assert not tool


@pytest.mark.parametrize("use_async", [False, True])
async def test_retry_binds_one_key(use_async):
    seen = []

    def send(req):
        key = req.headers["Idempotency-Key"]
        assert (
            json.loads(req.content)["idempotency_key_sha256"]
            == hashlib.sha256(key.encode()).hexdigest()
        )
        seen.append((key, req.content))
        if len(seen) == 1:
            return httpx.Response(
                503, json={"retryable": True, "reason": "in_progress"}, headers={"Retry-After": "0"}
            )
        return httpx.Response(200, json={"verdict": "allow"})

    transport = httpx.MockTransport(send)
    c = EvaluationClient(
        "https://core.test", "obx_test_f", transport=transport, async_transport=transport
    )
    result = await c.aevaluate({}) if use_async else c.evaluate({})
    assert result.verdict == Verdict.ALLOW
    assert len(seen) == 2 and seen[0] == seen[1]
