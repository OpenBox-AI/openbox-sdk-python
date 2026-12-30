"""Keycloak service-account authentication for Core v3 routes."""

from __future__ import annotations

import base64
import json
from urllib.parse import parse_qs

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from openbox_core.client import EvaluationClient
from openbox_core.errors import OpenBoxAuthError, OpenBoxConfigError, OpenBoxNetworkError
from openbox_core.instrumentation.http import set_ignored_url_prefixes, should_ignore_url
from openbox_core.workload_identity import (
    AUTH_BOOTSTRAP_PATH_V3,
    WORKLOAD_TOKEN_HEADER,
    WORKLOAD_TRANSITION_BOOTSTRAP_PATH_V3,
    WORKLOAD_TRANSITION_PROOF_PATH_V3,
    build_private_key_jwt,
    parse_workload_bootstrap_document,
    parse_workload_transition_bootstrap_response,
)

API_URL = "https://core.example.test"
API_KEY = "obx_test_workload"
AGENT_ID = "11111111-1111-4111-8111-111111111111"
SERVICE_ACCOUNT_ID = "22222222-2222-4222-8222-222222222222"
ACTIVATION_VERSION = "33333333-3333-4333-8333-333333333333"
CLIENT_ID = "openbox-agent-11111111-22222222"
ISSUER = "https://id.example.test/realms/openbox"
TOKEN_ENDPOINT = f"{ISSUER}/protocol/openid-connect/token"
KID = "workload-key-1"
TRANSITION_ID = "44444444-4444-4444-8444-444444444444"


def _private_key() -> str:
    from cryptography.hazmat.primitives import serialization

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()


PRIVATE_KEY = _private_key()


def bootstrap_body(**overrides: object) -> dict[str, object]:
    body: dict[str, object] = {
        "bootstrap_version": 3,
        "contract_version": 3,
        "token_endpoint": TOKEN_ENDPOINT,
        "issuer": ISSUER,
        "audience": "openbox-core",
        "client_id": CLIENT_ID,
        "service_account_id": SERVICE_ACCOUNT_ID,
        "activation_version": ACTIVATION_VERSION,
        "identity_source": "okta",
        "kid": KID,
    }
    body.update(overrides)
    return body


def _jwt_segment(token: str, index: int) -> dict[str, object]:
    segment = token.split(".")[index]
    segment += "=" * (-len(segment) % 4)
    return json.loads(base64.urlsafe_b64decode(segment))


class WorkloadServer:
    def __init__(self, *, bootstrap_status: int = 200, token_status: int = 200):
        self.bootstrap_status = bootstrap_status
        self.token_status = token_status
        self.calls: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        if request.url.path == AUTH_BOOTSTRAP_PATH_V3:
            if self.bootstrap_status == 409:
                return httpx.Response(
                    409,
                    json={"reason_code": "workload_identity_unavailable"},
                )
            return httpx.Response(self.bootstrap_status, json=bootstrap_body())
        if str(request.url) == TOKEN_ENDPOINT:
            return httpx.Response(
                self.token_status,
                json={
                    "access_token": "keycloak-access-token",
                    "token_type": "Bearer",
                    "expires_in": 300,
                },
            )
        return httpx.Response(200, json={"allowed": True, "verdict": "ALLOW"})


def make_client(server: WorkloadServer) -> EvaluationClient:
    transport = httpx.MockTransport(server)
    return EvaluationClient(
        API_URL,
        API_KEY,
        workload_private_key=PRIVATE_KEY,
        transport=transport,
        async_transport=transport,
    )


class TestWorkloadBootstrap:
    def test_parses_strict_public_metadata(self):
        document = parse_workload_bootstrap_document(bootstrap_body())

        assert document.client_id == CLIENT_ID
        assert document.service_account_id == SERVICE_ACCOUNT_ID
        assert document.activation_version == ACTIVATION_VERSION
        assert document.identity_source == "okta"
        assert "PRIVATE KEY" not in repr(document)

    @pytest.mark.parametrize(
        ("overrides", "message"),
        [
            ({"bootstrap_version": 2}, "bootstrap version"),
            ({"contract_version": 2}, "contract version"),
            ({"identity_source": "unknown"}, "identity_source"),
            ({"service_account_id": "not-a-uuid"}, "service_account_id"),
            ({"token_endpoint": "https://other.test/token"}, "token_endpoint"),
        ],
    )
    def test_rejects_malformed_or_cross_origin_metadata(self, overrides, message):
        with pytest.raises(OpenBoxConfigError, match=message):
            parse_workload_bootstrap_document(bootstrap_body(**overrides))

    def test_builds_short_lived_exact_client_assertion(self):
        document = parse_workload_bootstrap_document(bootstrap_body())

        assertion = build_private_key_jwt(
            PRIVATE_KEY,
            document,
            issued_at=1_700_000_000,
            jti="assertion-1",
        )

        assert _jwt_segment(assertion, 0) == {
            "alg": "RS256",
            "kid": KID,
            "typ": "JWT",
        }
        assert _jwt_segment(assertion, 1) == {
            "aud": TOKEN_ENDPOINT,
            "exp": 1_700_000_060,
            "iat": 1_700_000_000,
            "iss": CLIENT_ID,
            "jti": "assertion-1",
            "sub": CLIENT_ID,
        }

    def test_parses_transition_candidate_metadata(self):
        document = parse_workload_transition_bootstrap_response(
            200,
            json.dumps(
                {
                    "bootstrap_version": 3,
                    "contract_version": 3,
                    "transition_id": TRANSITION_ID,
                    "token_endpoint": TOKEN_ENDPOINT,
                    "client_id": CLIENT_ID,
                    "kid": KID,
                    "identity_source": "okta",
                    "expires_at": "2026-08-16T12:00:00Z",
                }
            ).encode(),
        )

        assert document.transition_id == TRANSITION_ID
        assert document.client_id == CLIENT_ID
        assert document.expires_at.tzinfo is not None


class TestWorkloadRouting:
    @pytest.mark.parametrize(
        "private_key",
        [
            "not-a-key",
            "-----BEGIN PRIVATE KEY-----\nsensitive-junk\n-----END PRIVATE KEY-----",
        ],
    )
    def test_malformed_key_names_workload_field_without_disclosing_key(self, private_key):
        server = WorkloadServer()
        transport = httpx.MockTransport(server)
        client = EvaluationClient(
            API_URL,
            API_KEY,
            workload_private_key=private_key,
            transport=transport,
        )

        with pytest.raises(OpenBoxConfigError) as exc_info:
            client.validate_api_key()

        assert str(exc_info.value) == (
            "Invalid workload_private_key: could not load a PKCS8 PEM RSA "
            "private key (key bytes not shown)."
        )
        assert private_key not in str(exc_info.value)
        assert server.calls == []

    def test_internal_token_exchange_is_not_governed(self, monkeypatch):
        server = WorkloadServer()
        client = make_client(server)
        original_send = httpx.Client.send
        governed_urls: list[str] = []

        def instrumented_send(client, request, *args, **kwargs):
            url = str(request.url)
            if not should_ignore_url(url):
                governed_urls.append(url)
            return original_send(client, request, *args, **kwargs)

        monkeypatch.setattr(httpx.Client, "send", instrumented_send)
        set_ignored_url_prefixes({API_URL})
        try:
            assert client.validate_api_key() is True
        finally:
            set_ignored_url_prefixes(set())

        assert governed_urls == []

    def test_composes_api_key_and_workload_token_on_v3(self):
        server = WorkloadServer()
        client = make_client(server)

        assert client.validate_api_key() is True

        bootstrap = server.calls[0]
        token = server.calls[1]
        governed = server.calls[2]
        assert bootstrap.url.path == "/api/v3/auth/bootstrap"
        assert bootstrap.headers["authorization"] == f"Bearer {API_KEY}"
        assert WORKLOAD_TOKEN_HEADER.lower() not in bootstrap.headers
        assert str(token.url) == TOKEN_ENDPOINT
        assert "authorization" not in token.headers
        form = parse_qs(token.content.decode())
        assert form["grant_type"] == ["client_credentials"]
        assert form["client_id"] == [CLIENT_ID]
        assert _jwt_segment(form["client_assertion"][0], 0)["kid"] == KID
        assert governed.url.path == "/api/v3/auth/validate"
        assert governed.headers["authorization"] == f"Bearer {API_KEY}"
        assert governed.headers[WORKLOAD_TOKEN_HEADER] == "keycloak-access-token"
        assert "x-openbox-agent-assertion" not in governed.headers

    def test_reuses_cached_bootstrap_and_access_token(self):
        server = WorkloadServer()
        client = make_client(server)

        client.validate_api_key()
        client.validate_api_key()

        assert [request.url.path for request in server.calls].count(AUTH_BOOTSTRAP_PATH_V3) == 1
        assert [str(request.url) for request in server.calls].count(TOKEN_ENDPOINT) == 1
        assert [request.url.path for request in server.calls].count("/api/v3/auth/validate") == 2

    def test_explicit_unavailable_response_preserves_v1(self):
        server = WorkloadServer(bootstrap_status=409)
        client = make_client(server)

        assert client.validate_api_key() is True

        assert server.calls[-1].url.path == "/api/v1/auth/validate"
        assert WORKLOAD_TOKEN_HEADER.lower() not in server.calls[-1].headers

    def test_older_core_without_v3_preserves_v1(self):
        server = WorkloadServer(bootstrap_status=404)
        client = make_client(server)

        assert client.validate_api_key() is True
        assert server.calls[-1].url.path == "/api/v1/auth/validate"

    def test_does_not_downgrade_when_active_token_exchange_fails(self):
        server = WorkloadServer(token_status=400)
        client = make_client(server)

        with pytest.raises(OpenBoxAuthError, match="token exchange"):
            client.validate_api_key()

        assert not any(request.url.path.startswith("/api/v1/") for request in server.calls)
        assert not any(request.url.path.startswith("/api/v2/") for request in server.calls)

    def test_bootstrap_outage_does_not_downgrade(self):
        server = WorkloadServer(bootstrap_status=503)
        client = make_client(server)

        with pytest.raises(OpenBoxNetworkError, match="workload identity bootstrap"):
            client.validate_api_key()

        assert not any(request.url.path.startswith("/api/v1/") for request in server.calls)

    @pytest.mark.asyncio
    async def test_async_requests_use_the_same_v3_contract(self):
        server = WorkloadServer()
        client = make_client(server)

        assert await client.avalidate_api_key() is True
        assert server.calls[-1].url.path == "/api/v3/auth/validate"
        assert server.calls[-1].headers[WORKLOAD_TOKEN_HEADER] == "keycloak-access-token"

    def test_workload_identity_allows_first_call_handoff(self):
        server = WorkloadServer()
        client = make_client(server)

        client.emit_handoff(AGENT_ID)

        assert server.calls[-1].url.path == "/api/v3/handoffs"


class WorkloadTransitionServer:
    def __init__(self):
        self.calls: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        if request.url.path == WORKLOAD_TRANSITION_BOOTSTRAP_PATH_V3:
            return httpx.Response(
                200,
                json={
                    "bootstrap_version": 3,
                    "contract_version": 3,
                    "transition_id": TRANSITION_ID,
                    "token_endpoint": TOKEN_ENDPOINT,
                    "client_id": CLIENT_ID,
                    "kid": KID,
                    "identity_source": "okta",
                    "expires_at": "2026-08-16T12:00:00Z",
                },
            )
        if request.url.path == WORKLOAD_TRANSITION_PROOF_PATH_V3:
            return httpx.Response(200, json={"proof_verified": True})
        return httpx.Response(404)


class TestWorkloadTransitionProof:
    def test_malformed_candidate_names_candidate_field(self):
        server = WorkloadTransitionServer()
        transport = httpx.MockTransport(server)
        client = EvaluationClient(
            API_URL,
            API_KEY,
            transport=transport,
        )

        with pytest.raises(OpenBoxConfigError) as exc_info:
            client.prove_workload_identity_transition(
                TRANSITION_ID,
                candidate_private_key="not-a-candidate-key",
            )

        assert str(exc_info.value).startswith("Invalid candidate_private_key:")
        assert "not-a-candidate-key" not in str(exc_info.value)
        assert [request.url.path for request in server.calls] == [
            WORKLOAD_TRANSITION_BOOTSTRAP_PATH_V3
        ]

    def test_proves_candidate_without_activating_or_exchanging_token(self):
        server = WorkloadTransitionServer()
        transport = httpx.MockTransport(server)
        client = EvaluationClient(
            API_URL,
            API_KEY,
            transport=transport,
            async_transport=transport,
        )

        result = client.prove_workload_identity_transition(
            TRANSITION_ID, candidate_private_key=PRIVATE_KEY
        )

        assert result == {"proof_verified": True}
        assert [request.url.path for request in server.calls] == [
            WORKLOAD_TRANSITION_BOOTSTRAP_PATH_V3,
            WORKLOAD_TRANSITION_PROOF_PATH_V3,
        ]
        bootstrap, proof = server.calls
        assert bootstrap.headers["authorization"] == f"Bearer {API_KEY}"
        assert bootstrap.url.params["transition_id"] == TRANSITION_ID
        assert proof.headers["authorization"] == f"Bearer {API_KEY}"
        payload = json.loads(proof.content)
        assert payload["transition_id"] == TRANSITION_ID
        assert _jwt_segment(payload["client_assertion"], 0)["kid"] == KID
        claims = _jwt_segment(payload["client_assertion"], 1)
        assert claims["iss"] == CLIENT_ID
        assert claims["sub"] == CLIENT_ID
        assert claims["aud"] == TOKEN_ENDPOINT
        assert claims["exp"] - claims["iat"] == 60
        assert not any(str(request.url) == TOKEN_ENDPOINT for request in server.calls)

    @pytest.mark.asyncio
    async def test_async_candidate_proof_uses_same_contract(self):
        server = WorkloadTransitionServer()
        transport = httpx.MockTransport(server)
        client = EvaluationClient(
            API_URL,
            API_KEY,
            transport=transport,
            async_transport=transport,
        )

        result = await client.aprove_workload_identity_transition(
            TRANSITION_ID, candidate_private_key=PRIVATE_KEY
        )

        assert result == {"proof_verified": True}


class CredentialFailureServer(WorkloadServer):
    """Token endpoint fails on the ``fail_on``-th exchange (1-based); evaluate
    answers ``evaluate_status``."""

    def __init__(self, *, token_error=None, fail_on=1, bootstrap_error=None, evaluate_status=200):
        super().__init__()
        self.token_error = token_error
        self.fail_on = fail_on
        self.bootstrap_error = bootstrap_error
        self.evaluate_status = evaluate_status
        self.exchanges = 0

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == AUTH_BOOTSTRAP_PATH_V3 and self.bootstrap_error is not None:
            self.calls.append(request)
            raise self.bootstrap_error
        if str(request.url) == TOKEN_ENDPOINT:
            self.calls.append(request)
            self.exchanges += 1
            if self.token_error is not None and self.exchanges >= self.fail_on:
                raise self.token_error
            return httpx.Response(
                200,
                json={"access_token": "t", "token_type": "Bearer", "expires_in": 300},
            )
        if request.url.path == "/api/v3/governance/evaluate":
            self.calls.append(request)
            return httpx.Response(self.evaluate_status, json={"verdict": "allow"})
        return super().__call__(request)

    def evaluations(self) -> int:
        return sum(1 for r in self.calls if r.url.path == "/api/v3/governance/evaluate")


def _credential_client(server: CredentialFailureServer, on_api_error: str) -> EvaluationClient:
    transport = httpx.MockTransport(server)
    fallbacks: list = []
    client = EvaluationClient(
        API_URL,
        API_KEY,
        workload_private_key=PRIVATE_KEY,
        on_api_error=on_api_error,
        on_fallback=fallbacks.append,
        transport=transport,
        async_transport=transport,
    )
    client.fallbacks = fallbacks  # type: ignore[attr-defined]
    return client


@pytest.mark.parametrize("on_api_error", ["fail_open", "fail_closed"])
class TestCredentialFailureBlocksEvaluate:
    """A failure to obtain or attach credentials blocks under every policy: it
    raises, it is never an outage, and it never becomes a fail-open ALLOW."""

    def test_token_exchange_timeout(self, on_api_error):
        server = CredentialFailureServer(token_error=httpx.ReadTimeout("slow keycloak"))
        client = _credential_client(server, on_api_error)
        with pytest.raises(OpenBoxNetworkError, match="token exchange"):
            client.evaluate({"x": 1})
        assert server.evaluations() == 0
        assert client.fallbacks == []

    async def test_bootstrap_unreachable(self, on_api_error):
        server = CredentialFailureServer(bootstrap_error=httpx.ConnectError("down"))
        client = _credential_client(server, on_api_error)
        with pytest.raises(OpenBoxNetworkError, match="bootstrap"):
            await client.aevaluate({"x": 1})
        assert server.evaluations() == 0

    def test_token_rejected(self, on_api_error):
        server = WorkloadServer(token_status=401)
        client = _credential_client(server, on_api_error)  # type: ignore[arg-type]
        with pytest.raises(OpenBoxAuthError):
            client.evaluate({"x": 1})

    @pytest.mark.parametrize("sync", [True, False])
    async def test_token_refresh_failing_on_a_retry_is_not_an_outage(
        self, monkeypatch, on_api_error, sync
    ):
        """Attempt 1 hits a 503; the retry must re-exchange the token, and that
        times out. The evaluate raises — it is not retried as an outage and
        does not fail open after the attempts run out."""
        _tokens_always_stale(monkeypatch)
        server = CredentialFailureServer(
            token_error=httpx.ReadTimeout("slow keycloak"), fail_on=2, evaluate_status=503
        )
        client = _credential_client(server, on_api_error)
        with pytest.raises(OpenBoxNetworkError, match="token exchange"):
            if sync:
                client.evaluate({"x": 1})
            else:
                await client.aevaluate({"x": 1})
        assert server.evaluations() == 1
        assert client.fallbacks == []


def _tokens_always_stale(monkeypatch) -> None:
    from openbox_core.workload_identity import WorkloadAccessToken

    monkeypatch.setattr(WorkloadAccessToken, "is_fresh", lambda self, now=None: False)


@pytest.mark.parametrize("on_api_error", ["fail_open", "fail_closed"])
def test_signing_failure_on_a_retry_raises(monkeypatch, on_api_error):
    """Any exception while re-attaching credentials on a retry — even one that
    is not an OpenBoxError, such as a raw httpx error from a future identity
    path — raises instead of being read as an evaluate outage."""
    server = CredentialFailureServer(evaluate_status=503)
    client = _credential_client(server, on_api_error)
    real = client._prepared
    calls = {"n": 0}

    def flaky(*args, **kwargs):
        calls["n"] += 1
        if calls["n"] > 1:
            raise httpx.ConnectTimeout("identity provider timed out")
        return real(*args, **kwargs)

    monkeypatch.setattr(client, "_prepared", flaky)
    with pytest.raises(OpenBoxConfigError, match="credentials"):
        client.evaluate({"x": 1})
    assert server.evaluations() == 1
    assert client.fallbacks == []
