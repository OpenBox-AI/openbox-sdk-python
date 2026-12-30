"""Sync + async EvaluationClient for OpenBox Core.

v1 (OpenBox DID / inferred legacy_unsigned) endpoints:
    POST /api/v1/governance/evaluate   — lifecycle + hook evaluations
    POST /api/v1/governance/approval   — HITL approval polling
    GET  /api/v1/auth/validate         — API key / signing validation
    POST /api/v1/handoffs              — source-authenticated handoff

v2 (Okta AI Agent) endpoints — selected automatically when the client is
constructed with an ``OktaAgentIdentity`` (proposal §13.3; contract §2.2):
    POST /api/v2/governance/evaluate
    POST /api/v2/governance/approval
    GET  /api/v2/auth/validate
    POST /api/v2/handoffs

There is no cross-version retry: the identity type picks the route once per
call, and a v2 auth failure is never retried against v1 (or vice versa).

Transport rules:
- Signed requests send ``content=body_bytes`` — NEVER ``json=`` (client-side
  re-serialization breaks Core's body-hash verification).
- ``httpx`` is imported lazily so this module never taints pure import paths.
- A REFUSAL (HTTP 401/402/403, or any body with ``refusal: true``) on
  evaluate/approval always raises ``GovernanceRefusedError`` (a
  ``GovernanceBlockedError``) carrying Core's ``message``, ``refusal_reason``
  and status. It is never retried and ``on_api_error`` never applies — the
  same request gets the same answer until a key, plan or licence changes. A
  401/403 raises ``GovernanceAuthRefusedError``, which is ALSO the
  ``OpenBoxAuthError`` (``OpenBoxSigningError`` with a signing reason code)
  that 1.4.0 raised, so code catching the old classes still blocks.
- A MALFORMED 2xx (not a JSON object, or no verdict in the known vocabulary)
  is a contract violation: it is logged at ERROR and returns a BLOCK under
  every ``on_api_error`` — never the loose ALLOW default, never a fail-open.
- An OUTAGE (timeout, network error, 5xx) on evaluate is retried with backoff
  inside the client's ``timeout_seconds``: the first attempt gets the whole
  timeout, retries only use what is left, so the worst-case latency never
  grows and a slow-but-healthy Core is never cut short. Each attempt is
  re-signed (nonces are single-use) and carries one ``Idempotency-Key`` so Core
  answers a retry of an already-applied event with the original verdict, and
  one ``X-Request-ID`` so Core meters it once. Token, bootstrap and signing
  work for the first attempt happens before the budget starts.
- Other 4xx (400/404/409/413/422) are request errors: not retried.
- After that, ``on_api_error`` applies — contract violations raise before any
  send (see gate.py) and are never converted to fail-open ALLOWs:
    * fail_open (default): return allow-shaped ``EvaluationResult`` with
      ``fallback_used=True``, log it at ERROR and call ``on_fallback`` — a
      fail-open is never silent.
    * fail_closed: raise ``GovernanceAPIError`` (adapters map to native
      halt/block behavior).
- validate/handoff/transition-preflight still raise the typed auth errors
  on 401/403 — they are setup calls, not governed actions.
- A failure to obtain or attach CREDENTIALS (signing key, workload bootstrap
  or token exchange, a timeout while acquiring one) raises in every mode —
  it is never an outage and never a fail-open. Token and bootstrap I/O for
  the first attempt runs before the retry budget starts.
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import json
import logging
import threading
import time
import uuid
from collections.abc import Awaitable, Callable, Iterator
from contextvars import ContextVar
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any
from urllib.parse import urlencode

from .contracts.results import ApprovalResult, EvaluationResult, Verdict, parse_wire_verdict
from .errors import (
    REFUSAL_STATUS_CODES,
    GovernanceAPIError,
    OpenBoxAuthError,
    OpenBoxConfigError,
    OpenBoxError,
    OpenBoxNetworkError,
    OpenBoxSigningError,
    classify_refusal,
    error_body_message,
    map_signing_error,
)
from .identity import AgentIdentity, build_auth_headers, prepare_signed_request
from .identity_okta import OktaAgentIdentity, prepare_okta_signed_request
from .identity_transitions import (
    TRANSITION_PROOF_PATH,
    TRANSITION_PROOF_PATH_V2,
    build_okta_transition_proof_request,
    build_openbox_did_transition_proof_request,
)
from .identity_types import OktaAiAgentIdentityConfig, OpenBoxDidIdentityConfig
from .sdk_version import DEFAULT_SDK_ENGINE, DEFAULT_SDK_LANGUAGE

if TYPE_CHECKING:
    # Type-only: `from __future__ import annotations` defers every annotation, so
    # this costs nothing at runtime and keeps the bootstrap module off the import
    # path of a client that never bootstraps.
    from .bootstrap import IdentityBootstrapDocument

__all__ = [
    "EVALUATE_PATH",
    "APPROVAL_PATH",
    "AUTH_VALIDATE_PATH",
    "HANDOFF_PATH",
    "TRANSITION_PROOF_PATH",
    "EVALUATE_PATH_V2",
    "APPROVAL_PATH_V2",
    "AUTH_VALIDATE_PATH_V2",
    "HANDOFF_PATH_V2",
    "TRANSITION_PROOF_PATH_V2",
    "EVALUATE_PATH_V3",
    "APPROVAL_PATH_V3",
    "AUTH_VALIDATE_PATH_V3",
    "HANDOFF_PATH_V3",
    "WORKLOAD_TRANSITION_BOOTSTRAP_PATH_V3",
    "WORKLOAD_TRANSITION_PROOF_PATH_V3",
    "EvaluationClient",
    "FAIL_OPEN_LOG_MESSAGE",
    "IDEMPOTENCY_HEADER",
    "REQUEST_ID_HEADER",
    "asend_with_outage_retry",
    "check_expiration",
    "send_with_outage_retry",
    "status_detail",
]

logger = logging.getLogger(__name__)

# Logged at ERROR every time fail_open lets an action run ungoverned.
FAIL_OPEN_LOG_MESSAGE = (
    "OpenBox governance unavailable — action allowed without policy evaluation "
    "(fail_open): %s"
)

# Set while sending telemetry that no action waits on.
_TELEMETRY_ONLY: ContextVar[bool] = ContextVar("openbox_telemetry_only", default=False)


@contextlib.contextmanager
def telemetry_only() -> Iterator[None]:
    """Mark the evaluations inside as telemetry. If Core cannot take one, no
    action was blocked or ran ungoverned, so the failure is logged at WARNING
    as an undelivered event and ``on_fallback`` is not called."""
    token = _TELEMETRY_ONLY.set(True)
    try:
        yield
    finally:
        _TELEMETRY_ONLY.reset(token)


def _log_failure(message: str, reason: str) -> None:
    """Log what a refusal or an outage did to the action, at ERROR."""
    if _TELEMETRY_ONLY.get():
        logger.warning(
            "OpenBox telemetry not delivered (no action depended on it): %s", reason
        )
    else:
        logger.error(message, reason)


# Evaluate outage retry inside ``timeout_seconds``: the FIRST attempt gets the
# whole timeout (exactly the old per-request timeout, so a slow but healthy
# Core still answers on the first try); retries only use what is left, so they
# follow fast failures (connection refused/reset, 5xx) and never a slow
# timeout. A backoff sleep only happens when at least as much budget would
# remain for the next attempt.
_EVALUATE_MAX_ATTEMPTS = 3
_RETRY_BACKOFF_SECONDS = 0.2  # doubles per retry
IDEMPOTENCY_HEADER = "Idempotency-Key"
# Core dedupes evaluation METERING on this header (governance.go billing
# pre-flight). Same value across one call's retries ⇒ billed once.
REQUEST_ID_HEADER = "X-Request-ID"

# v1 (OpenBox DID / inferred legacy_unsigned) routes — byte-compatible, unchanged.
EVALUATE_PATH = "/api/v1/governance/evaluate"
APPROVAL_PATH = "/api/v1/governance/approval"
AUTH_VALIDATE_PATH = "/api/v1/auth/validate"
HANDOFF_PATH = "/api/v1/handoffs"

# v2 (Okta AI Agent) routes (contract §2.2).
EVALUATE_PATH_V2 = "/api/v2/governance/evaluate"
APPROVAL_PATH_V2 = "/api/v2/governance/approval"
AUTH_VALIDATE_PATH_V2 = "/api/v2/auth/validate"
HANDOFF_PATH_V2 = "/api/v2/handoffs"

# v3 composes the existing API key with a Keycloak service-account token.
EVALUATE_PATH_V3 = "/api/v3/governance/evaluate"
APPROVAL_PATH_V3 = "/api/v3/governance/approval"
AUTH_VALIDATE_PATH_V3 = "/api/v3/auth/validate"
HANDOFF_PATH_V3 = "/api/v3/handoffs"
WORKLOAD_TRANSITION_BOOTSTRAP_PATH_V3 = "/api/v3/auth/workload-transition/bootstrap"
WORKLOAD_TRANSITION_PROOF_PATH_V3 = "/api/v3/auth/workload-transition/proof"

# Re-exported from identity_transitions for callers importing path constants
# from this module (matches the existing v1/v2 constant convention above).
# TRANSITION_PROOF_PATH / TRANSITION_PROOF_PATH_V2 imported above.


def check_expiration(data: dict) -> dict:
    """Set ``expired=True`` if ``approval_expiration_time`` is past.

    Modifies ``data`` in place and returns it. Handles ISO ``Z``, ISO offset,
    and space-separated DB formats. Parse failures are logged, never raised.
    """
    expiration_time_str = data.get("approval_expiration_time")
    if not expiration_time_str:
        return data
    try:
        normalized = str(expiration_time_str).replace("Z", "+00:00").replace(" ", "T")
        expiration_time = datetime.fromisoformat(normalized)
        if expiration_time.tzinfo is None:
            expiration_time = expiration_time.replace(tzinfo=UTC)
        if datetime.now(UTC) > expiration_time:
            data["expired"] = True
    except (ValueError, TypeError) as e:
        logger.warning(f"Failed to parse approval_expiration_time '{expiration_time_str}': {e}")
    return data


_SESSION_CLOSING_EVENTS = frozenset({"WorkflowCompleted", "WorkflowFailed"})


def _closes_session(payload: Any) -> bool:
    return isinstance(payload, dict) and payload.get("event_type") in _SESSION_CLOSING_EVENTS


def _drain_provenance(payload: dict[str, Any]) -> None:
    """Let this session's in-flight OpenRouter provenance reach Core before the
    session closes.

    The last model call's lookup finishes after the workflow returns; Core does
    not record spans that arrive after the session's closing event, so without
    this wait the final call is always missing from the Provenance tab. Only
    the closing session's lookups are awaited, bounded by the lookup budget,
    and it is a no-op when none are pending.
    """
    from .instrumentation.openrouter_provenance import drain_openrouter_provenance

    drain_openrouter_provenance(
        workflow_id=str(payload.get("workflow_id") or ""),
        run_id=str(payload.get("run_id") or ""),
    )


def _extract_reason_code(body: bytes | None) -> str | None:
    """Machine reason code from Core's JSON error body, if present."""
    if not body:
        return None
    try:
        data = json.loads(body.decode("utf-8", errors="replace"))
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    code = data.get("reason_code") or data.get("code") or data.get("reason")
    return code if isinstance(code, str) else None


def _budget_seconds(timeout: Any) -> float | None:
    """The retry budget: the caller's own timeout — for an ``httpx.Timeout``,
    its largest set value (e.g. a long read). None when nothing is set
    (``timeout=None`` is httpx's "no timeout"): then only the attempt limit
    bounds the retries."""
    if timeout is None:
        return None
    if isinstance(timeout, int | float):
        return float(timeout)
    limits = [
        v
        for v in (timeout.connect, timeout.read, timeout.write, timeout.pool)
        if v is not None
    ]
    return max(limits) if limits else None


def _attempt_timeout(timeout: Any, deadline: float | None, attempt: int) -> Any:
    """The timeout for one attempt.

    The first attempt gets the caller's timeout UNCHANGED — the exact old
    per-request timeout, including a custom ``httpx.Timeout`` (say connect=5,
    read=60). A retry keeps each of the caller's values but caps it by the
    budget that is left, so retries never stretch the worst-case latency.
    """
    if attempt == 1 or deadline is None:
        return timeout
    remaining = max(deadline - time.monotonic(), 0.001)
    if isinstance(timeout, int | float):
        return min(float(timeout), remaining)
    import httpx

    def cap(value: float | None) -> float:
        return remaining if value is None else min(value, remaining)

    return httpx.Timeout(
        connect=cap(timeout.connect),
        read=cap(timeout.read),
        write=cap(timeout.write),
        pool=cap(timeout.pool),
    )


def _retry_delay(deadline: float | None, attempt: int) -> float | None:
    """Backoff before the next attempt, or None when out of attempts/budget."""
    if attempt >= _EVALUATE_MAX_ATTEMPTS:
        return None
    delay = _RETRY_BACKOFF_SECONDS * 2 ** (attempt - 1)
    # Retry only if budget is left and the next attempt would get at least as
    # long as the wait — nothing is retried after a timeout that used it all.
    if deadline is not None and deadline - time.monotonic() <= 2 * delay:
        return None
    return delay


# ``budget_seconds`` default: derive the budget from ``timeout`` itself.
_BUDGET_FROM_TIMEOUT: Any = object()


def _deadline(timeout: Any, budget_seconds: Any = _BUDGET_FROM_TIMEOUT) -> float | None:
    budget = (
        _budget_seconds(timeout) if budget_seconds is _BUDGET_FROM_TIMEOUT else budget_seconds
    )
    return None if budget is None else time.monotonic() + budget


def _status_only(response: Any, error: Exception) -> Any | None:
    """``response`` with its unreadable body replaced by a note, when the
    status alone is enough to classify it; None when ``error`` must be raised.

    - A 401/402/403 is a refusal whatever happens to its body: read as
      "unreachable", a dropped connection would turn it into a fail-open.
    - A body that arrived but cannot be decoded (say a gzip header over bytes
      that are not gzip) keeps any status: a 2xx becomes a malformed verdict
      (BLOCK in every mode), a 5xx an outage.
    - Any other body cut short is an outage: the answer never fully arrived.
    """
    import httpx

    undecodable = isinstance(error, httpx.DecodingError)
    if not undecodable and response.status_code not in REFUSAL_STATUS_CODES:
        return None
    problem = "undecodable" if undecodable else "unreadable"
    return httpx.Response(
        response.status_code,
        content=f"<{problem} response body: {error}>".encode(),
        request=response.request,
    )


def _post_and_read(http: Any, url: str, **kwargs: Any) -> Any:
    """POST and read the body, keeping the status when reading fails but the
    status already decides the outcome (see :func:`_status_only`)."""
    response = http.send(http.build_request("POST", url, **kwargs), stream=True)
    try:
        response.read()
    except Exception as error:
        # Closing a broken connection may fail too; the read error is the
        # one that matters.
        with contextlib.suppress(Exception):
            response.close()
        kept = _status_only(response, error)
        if kept is None:
            raise
        return kept
    return response


async def _apost_and_read(http: Any, url: str, **kwargs: Any) -> Any:
    """Async :func:`_post_and_read`."""
    response = await http.send(http.build_request("POST", url, **kwargs), stream=True)
    try:
        await response.aread()
    except Exception as error:
        with contextlib.suppress(Exception):
            await response.aclose()
        kept = _status_only(response, error)
        if kept is None:
            raise
        return kept
    return response


def _snapshot(payload: dict) -> dict:
    """The event as it is now, detached from the caller's object. Every
    attempt serializes this copy, so a payload mutated during the backoff
    cannot send different bytes under the same ``Idempotency-Key`` (Core
    answers that with a 409 instead of the original verdict)."""
    return json.loads(json.dumps(payload))


def status_detail(response: Any) -> str:
    """``HTTP <status>[: <Core message>]`` for logs and fallback reasons."""
    message = error_body_message(response.content)
    return f"HTTP {response.status_code}" + (f": {message}" if message else "")


def _error_failure(error: Exception) -> tuple[str, bool]:
    """``(reason, retryable)`` for an httpx error raised while sending.

    Timeouts and connection/protocol errors are outages (retried); any other
    httpx error would only repeat. A non-httpx exception is not an outage at
    all and is re-raised unchanged — it must never become a fail-open ALLOW.
    """
    import httpx

    if not isinstance(error, httpx.HTTPError):
        raise error
    reason = f"Governance API unreachable ({type(error).__name__}): {error}"
    return reason, isinstance(error, httpx.TransportError)


def _outage_reason(response: Any) -> str | None:
    """Reason for a 5xx outage; None when the response is the caller's to
    handle (a verdict, a refusal — even a 5xx carrying ``refusal: true`` — or
    a request error)."""
    status = response.status_code
    if status < 500 or classify_refusal(status, response.content) is not None:
        return None
    return f"Governance API error: {status_detail(response)}"


def _credential_failure(exc: Exception) -> OpenBoxError:
    """A failure to obtain or attach credentials (signing key, workload token
    or bootstrap, a timeout while acquiring one) on a retry attempt. Never an
    outage: as an ``OpenBoxError`` the retry helper re-raises it, so it blocks
    in every mode instead of failing open. The base's own token/bootstrap I/O
    already raises ``OpenBoxNetworkError``; this guards anything that does not.
    """
    if isinstance(exc, OpenBoxError):
        return exc
    return OpenBoxConfigError(f"Could not obtain or attach OpenBox credentials: {exc}")


def _give_up(reason: str, attempt: int) -> GovernanceAPIError:
    if attempt > 1:
        reason = f"{reason} (after {attempt} attempts)"
    return GovernanceAPIError(reason)


def send_with_outage_retry(
    send: Callable[[Any], Any], timeout: Any, *, budget_seconds: Any = _BUDGET_FROM_TIMEOUT
) -> Any:
    """Run ``send(attempt_timeout)`` and retry outages inside a time budget.

    ``timeout`` is the caller's own per-request timeout — seconds, or the
    ``httpx.Timeout`` its client is configured with (pass ``client.timeout``).
    The first attempt gets it unchanged; retries get it capped by the budget
    left. The budget is ``budget_seconds`` — the configured evaluate timeout
    (``None``: attempt limit only) — and defaults to ``timeout`` itself (its
    largest value for an ``httpx.Timeout``). Pass it whenever the timeout's
    shape is wider than the evaluate timeout, e.g. a 60 s read floor on a
    0.5 s evaluate timeout. ``send`` performs ONE attempt with the timeout
    it is given and returns the httpx response; it must re-sign each time
    (nonces are single-use). Returns the first response that is not an outage
    — verdicts, refusals and request errors are the caller's to classify.
    Raises ``GovernanceAPIError`` once the outage outlasts the attempts or the
    budget; the caller then applies ``on_api_error``.
    """
    deadline = _deadline(timeout, budget_seconds)
    for attempt in range(1, _EVALUATE_MAX_ATTEMPTS + 1):
        try:
            response = send(_attempt_timeout(timeout, deadline, attempt))
        except OpenBoxError:
            raise  # the SDK's own signing/config/identity errors are not outages
        except Exception as e:  # network layer (non-httpx errors re-raise)
            reason, retryable = _error_failure(e)
        else:
            outage = _outage_reason(response)
            if outage is None:
                return response
            reason, retryable = outage, True
        delay = _retry_delay(deadline, attempt) if retryable else None
        if delay is None:
            raise _give_up(reason, attempt)
        logger.warning("%s — retrying in %.2fs (attempt %d)", reason, delay, attempt)
        time.sleep(delay)
    raise AssertionError("unreachable")  # pragma: no cover


async def asend_with_outage_retry(
    send: Callable[[Any], Awaitable[Any]],
    timeout: Any,
    *,
    budget_seconds: Any = _BUDGET_FROM_TIMEOUT,
) -> Any:
    """Async :func:`send_with_outage_retry`."""
    deadline = _deadline(timeout, budget_seconds)
    for attempt in range(1, _EVALUATE_MAX_ATTEMPTS + 1):
        try:
            response = await send(_attempt_timeout(timeout, deadline, attempt))
        except OpenBoxError:
            raise  # the SDK's own signing/config/identity errors are not outages
        except Exception as e:
            reason, retryable = _error_failure(e)
        else:
            outage = _outage_reason(response)
            if outage is None:
                return response
            reason, retryable = outage, True
        delay = _retry_delay(deadline, attempt) if retryable else None
        if delay is None:
            raise _give_up(reason, attempt)
        logger.warning("%s — retrying in %.2fs (attempt %d)", reason, delay, attempt)
        await asyncio.sleep(delay)
    raise AssertionError("unreachable")  # pragma: no cover


class EvaluationClient:
    """HTTP client for the OpenBox Core governance API (sync + async).

    Holds persistent ``httpx.Client``/``httpx.AsyncClient`` instances created
    lazily on first use; call :meth:`close`/:meth:`aclose` on shutdown.
    """

    def __init__(
        self,
        api_url: str,
        api_key: str,
        *,
        timeout_seconds: float | None = 30.0,
        on_api_error: str = "fail_open",
        identity: AgentIdentity | OktaAgentIdentity | None = None,
        okta_bootstrap_private_key: str | None = None,
        workload_private_key: str | None = None,
        sdk_version: str | None = None,
        sdk_engine: str = DEFAULT_SDK_ENGINE,
        sdk_language: str = DEFAULT_SDK_LANGUAGE,
        transport: Any = None,
        async_transport: Any = None,
        on_fallback: Callable[[EvaluationResult], None | Awaitable[None]] | None = None,
    ):
        """Args:
        api_url: Core base URL (no trailing slash needed).
        api_key: Bearer API key.
        timeout_seconds: Per-request timeout; None is httpx's "no timeout"
            (evaluate retries are then bounded by the attempt limit only).
        on_api_error: "fail_open" (default) or "fail_closed".
        identity: Loaded identity for signed requests — an
            ``AgentIdentity`` selects v1 OpenBox DID routes, an
            ``OktaAgentIdentity`` selects v2 Okta AI Agent routes, and
            ``None`` selects inferred v1 legacy_unsigned (API-key-only).
        okta_bootstrap_private_key: PKCS8 PEM RSA private key for BOOTSTRAP
            mode — the client fetches this agent's non-secret identity
            metadata from ``GET /api/v2/auth/bootstrap`` and builds its
            ``OktaAgentIdentity`` from the result. Mutually exclusive with
            ``identity``. Supplying it makes this a v2 client IMMEDIATELY —
            before the fetch completes — so a bootstrap failure can never be
            mistaken for "no v2 identity configured" and silently downgrade
            the request to v1.
        workload_private_key: PKCS8 PEM RSA key for the active Keycloak
            service account. Explicitly absent v3 authority preserves the
            current v1/v2 route; advertised authority never downgrades after
            a bootstrap or token-exchange failure.
        sdk_version/sdk_engine/sdk_language: Values used to build
            X-OpenBox-SDK-Version as openbox-{engine}-{language}-v{version}.
        transport/async_transport: Optional httpx transports (tests inject
            ``httpx.MockTransport`` here; production leaves them None).
        on_fallback: Called with the fallback ``EvaluationResult`` every time
            fail_open lets an action run without a policy decision. May be
            ``async``: ``aevaluate`` awaits it; ``evaluate`` schedules it on
            the running event loop, or runs it to completion when there is
            none. A callback that raises ``Exception`` is logged, never
            allowed to change the outcome.
        """
        if on_api_error not in ("fail_open", "fail_closed"):
            raise ValueError(
                f"on_api_error must be 'fail_open' or 'fail_closed', got {on_api_error!r}"
            )
        if okta_bootstrap_private_key and identity is not None:
            raise OpenBoxConfigError(
                "EvaluationClient received both okta_bootstrap_private_key and a "
                "resolved identity; supply exactly one — bootstrap mode fetches the "
                "metadata a resolved identity already carries."
            )
        self._api_url = api_url.rstrip("/")
        self._api_key = api_key
        self._timeout = timeout_seconds
        self._on_api_error = on_api_error
        self._identity = identity
        self._okta_bootstrap_private_key = okta_bootstrap_private_key
        self._workload_private_key = workload_private_key
        # Populated once Core's metadata arrives; replaced by refresh.
        self._bootstrap_document: IdentityBootstrapDocument | None = None
        # Single-flight guards so concurrent first requests perform ONE fetch.
        #
        # Constructed HERE, not lazily. `if lock is None: lock = Lock()` is a
        # load/call/store, and CPython may switch threads after the Lock() call
        # returns but before the store — so two threads can each bind a
        # different lock object and both enter the critical section. Eagerly
        # constructing costs nothing (threading.Lock is trivial, and asyncio.Lock
        # binds its event loop lazily on first contended acquire, not at
        # construction, on the Python versions this package supports).
        self._bootstrap_lock = threading.Lock()
        self._abootstrap_lock = asyncio.Lock()
        self._workload_lock = threading.Lock()
        self._aworkload_lock = asyncio.Lock()
        self._workload_document: Any = None
        self._workload_token: Any = None
        self._workload_unavailable_until: datetime | None = None
        self._sdk_version = sdk_version
        self._sdk_engine = sdk_engine
        self._sdk_language = sdk_language
        self._transport = transport
        self._async_transport = async_transport
        self._on_fallback = on_fallback
        self._fallback_tasks: set[asyncio.Task[Any]] = set()  # strong refs until done
        self._sync_client: Any = None
        self._async_client: Any = None

    # ── Transport plumbing ────────────────────────────────────────────────

    def _sync(self) -> Any:
        if self._sync_client is None:
            import httpx

            self._sync_client = httpx.Client(timeout=self._timeout, transport=self._transport)
        return self._sync_client

    def _async(self) -> Any:
        if self._async_client is None:
            import httpx

            self._async_client = httpx.AsyncClient(
                timeout=self._timeout, transport=self._async_transport
            )
        return self._async_client

    def close(self) -> None:
        """Close the sync transport (idempotent)."""
        if self._sync_client is not None:
            self._sync_client.close()
            self._sync_client = None

    async def aclose(self) -> None:
        """Close both transports (idempotent)."""
        self.close()
        if self._async_client is not None:
            await self._async_client.aclose()
            self._async_client = None

    # ── Keycloak workload bootstrap ─────────────────────────────────────

    def workload_identity_metadata(self) -> Any:
        """Validated non-secret v3 authority metadata, or ``None``."""

        return self._workload_document

    def _workload_bootstrap_request(self) -> tuple[str, dict[str, str]]:
        from .workload_identity import AUTH_BOOTSTRAP_PATH_V3

        headers = build_auth_headers(
            self._api_key,
            sdk_version=self._sdk_version,
            sdk_engine=self._sdk_engine,
            sdk_language=self._sdk_language,
        )
        headers["Accept"] = "application/json"
        return f"{self._api_url}{AUTH_BOOTSTRAP_PATH_V3}", headers

    def _workload_token_request(self, document: Any) -> tuple[str, dict[str, str], bytes]:
        from .workload_identity import build_private_key_jwt

        private_key = self._workload_private_key
        if not private_key:
            raise OpenBoxConfigError("No Keycloak workload private key is configured.")
        assertion = build_private_key_jwt(
            private_key,
            document,
            key_label="workload_private_key",
        )
        body = urlencode(
            {
                "grant_type": "client_credentials",
                "client_id": document.client_id,
                "client_assertion_type": ("urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
                "client_assertion": assertion,
            }
        ).encode("ascii")
        return (
            document.token_endpoint,
            {
                "Accept": "application/json",
                "Content-Type": "application/x-www-form-urlencoded",
            },
            body,
        )

    def _exchange_workload_token(
        self, token_url: str, token_headers: dict[str, str], token_body: bytes
    ) -> Any:
        from .instrumentation.http import suppress_http_instrumentation

        # This SDK-owned authority exchange obtains the proof used to govern
        # the caller's operation. Governing it recursively would deadlock on
        # the workload-token lock and cannot produce a meaningful IAM check.
        with suppress_http_instrumentation():
            return self._sync().post(token_url, content=token_body, headers=token_headers)

    async def _aexchange_workload_token(
        self, token_url: str, token_headers: dict[str, str], token_body: bytes
    ) -> Any:
        from .instrumentation.http import suppress_http_instrumentation

        with suppress_http_instrumentation():
            return await self._async().post(token_url, content=token_body, headers=token_headers)

    def _fetch_workload_identity(self) -> str | None:
        from .identity_okta import load_rsa_pkcs8_private_key
        from .workload_identity import (
            parse_workload_bootstrap_response,
            parse_workload_token_response,
        )

        private_key = self._workload_private_key
        if not private_key:
            return None
        # Fail locally before publishing or requesting any authority metadata.
        load_rsa_pkcs8_private_key(private_key, key_label="workload_private_key")
        bootstrap_url, bootstrap_headers = self._workload_bootstrap_request()
        try:
            response = self._sync().get(bootstrap_url, headers=bootstrap_headers)
        except Exception as exc:
            raise OpenBoxNetworkError(
                f"OpenBox workload identity bootstrap is unavailable ({exc})."
            ) from exc
        document = parse_workload_bootstrap_response(response.status_code, response.content)
        if document is None:
            self._workload_unavailable_until = datetime.now(UTC) + timedelta(seconds=60)
            return None

        token_url, token_headers, token_body = self._workload_token_request(document)
        try:
            response = self._exchange_workload_token(token_url, token_headers, token_body)
        except Exception as exc:
            raise OpenBoxNetworkError(
                f"Keycloak workload token exchange is unavailable ({exc})."
            ) from exc
        token = parse_workload_token_response(response.status_code, response.content)
        # Publish the authority and token together; callers never observe a v3
        # authority without a usable token for that exact service account.
        self._workload_document = document
        self._workload_token = token
        self._workload_unavailable_until = None
        return token.value

    async def _afetch_workload_identity(self) -> str | None:
        from .identity_okta import load_rsa_pkcs8_private_key
        from .workload_identity import (
            parse_workload_bootstrap_response,
            parse_workload_token_response,
        )

        private_key = self._workload_private_key
        if not private_key:
            return None
        load_rsa_pkcs8_private_key(private_key, key_label="workload_private_key")
        bootstrap_url, bootstrap_headers = self._workload_bootstrap_request()
        try:
            response = await self._async().get(bootstrap_url, headers=bootstrap_headers)
        except Exception as exc:
            raise OpenBoxNetworkError(
                f"OpenBox workload identity bootstrap is unavailable ({exc})."
            ) from exc
        document = parse_workload_bootstrap_response(response.status_code, response.content)
        if document is None:
            self._workload_unavailable_until = datetime.now(UTC) + timedelta(seconds=60)
            return None

        token_url, token_headers, token_body = self._workload_token_request(document)
        try:
            response = await self._aexchange_workload_token(token_url, token_headers, token_body)
        except Exception as exc:
            raise OpenBoxNetworkError(
                f"Keycloak workload token exchange is unavailable ({exc})."
            ) from exc
        token = parse_workload_token_response(response.status_code, response.content)
        self._workload_document = document
        self._workload_token = token
        self._workload_unavailable_until = None
        return token.value

    def _refresh_workload_token(self) -> str:
        from .workload_identity import parse_workload_token_response

        document = self._workload_document
        if document is None:
            raise OpenBoxConfigError("No active workload identity metadata is cached.")
        token_url, token_headers, token_body = self._workload_token_request(document)
        try:
            response = self._exchange_workload_token(token_url, token_headers, token_body)
        except Exception as exc:
            raise OpenBoxNetworkError(
                f"Keycloak workload token exchange is unavailable ({exc})."
            ) from exc
        token = parse_workload_token_response(response.status_code, response.content)
        self._workload_token = token
        return token.value

    async def _arefresh_workload_token(self) -> str:
        from .workload_identity import parse_workload_token_response

        document = self._workload_document
        if document is None:
            raise OpenBoxConfigError("No active workload identity metadata is cached.")
        token_url, token_headers, token_body = self._workload_token_request(document)
        try:
            response = await self._aexchange_workload_token(token_url, token_headers, token_body)
        except Exception as exc:
            raise OpenBoxNetworkError(
                f"Keycloak workload token exchange is unavailable ({exc})."
            ) from exc
        token = parse_workload_token_response(response.status_code, response.content)
        self._workload_token = token
        return token.value

    def _ensure_workload_token(self) -> str | None:
        if not self._workload_private_key:
            return None
        token = self._workload_token
        if token is not None and token.is_fresh():
            return token.value
        unavailable_until = self._workload_unavailable_until
        if unavailable_until is not None and unavailable_until > datetime.now(UTC):
            return None
        with self._workload_lock:
            token = self._workload_token
            if token is not None and token.is_fresh():
                return token.value
            if self._workload_document is not None:
                return self._refresh_workload_token()
            return self._fetch_workload_identity()

    async def _aensure_workload_token(self) -> str | None:
        if not self._workload_private_key:
            return None
        token = self._workload_token
        if token is not None and token.is_fresh():
            return token.value
        unavailable_until = self._workload_unavailable_until
        if unavailable_until is not None and unavailable_until > datetime.now(UTC):
            return None
        async with self._aworkload_lock:
            token = self._workload_token
            if token is not None and token.is_fresh():
                return token.value
            if self._workload_document is not None:
                return await self._arefresh_workload_token()
            return await self._afetch_workload_identity()

    # ── Identity bootstrap ────────────────────────────────────────────────

    @property
    def _is_v2(self) -> bool:
        """True when this client is configured for the v2 (okta_ai_agent) method.

        Deliberately true while a bootstrap is still pending. Route selection must
        not depend on whether the metadata has ARRIVED yet — otherwise an
        unreachable Core would turn a v2 client into a v1 one and send an unsigned
        request, which no failure is ever permitted to cause.
        """
        return isinstance(self._identity, OktaAgentIdentity) or bool(
            self._okta_bootstrap_private_key
        )

    def identity_metadata(self) -> IdentityBootstrapDocument | None:
        """The validated bootstrap document, or None.

        Non-secret; safe to log.
        """
        return self._bootstrap_document

    def _bootstrap_request(self) -> tuple[str, dict]:
        """URL + headers for the bootstrap GET.

        API-key-only, so it builds headers directly rather than going through
        ``_prepared`` — which would sign, and cannot, since the response is what
        makes signing possible.
        """
        from .bootstrap import AUTH_BOOTSTRAP_PATH_V2

        headers = build_auth_headers(
            self._api_key,
            sdk_version=self._sdk_version,
            sdk_engine=self._sdk_engine,
            sdk_language=self._sdk_language,
        )
        headers["Accept"] = "application/json"
        return f"{self._api_url}{AUTH_BOOTSTRAP_PATH_V2}", headers

    def _identity_from_document(
        self, document: IdentityBootstrapDocument, private_key_pem: str
    ) -> OktaAgentIdentity:
        """Build the v2 identity from a validated document + the local key.

        The thumbprint check has already passed by the time this is called.
        """
        from .identity_types import OktaAiAgentIdentityConfig

        return OktaAgentIdentity.from_config(
            OktaAiAgentIdentityConfig(
                openbox_agent_id=document.openbox_agent_id,
                organization_id=document.organization_id,
                deployment_id=document.deployment_id,
                external_agent_id=document.okta.external_agent_id,
                key_id=document.okta.credential_kid,
                audience=document.assertion_audience,
                private_key=private_key_pem,
                algorithm="RS256",
            )
        )

    def _run_bootstrap(self) -> IdentityBootstrapDocument:
        """Fetch, validate, thumbprint-check, and build the identity (sync).

        Order matters: the local key is parsed and size-checked first (a malformed
        or undersized key fails without a network round trip), then the document is
        fetched and structurally validated, then the thumbprint is compared. Only
        after ALL of that is the document published.
        """
        from .bootstrap import assert_private_key_matches_document, parse_bootstrap_response
        from .identity_okta import load_rsa_pkcs8_private_key

        private_key_pem = self._okta_bootstrap_private_key
        if not private_key_pem:
            raise OpenBoxConfigError("No Okta identity is configured for this client.")

        # Fails locally, before any request, on a malformed / non-RSA / undersized key.
        load_rsa_pkcs8_private_key(private_key_pem)

        url, headers = self._bootstrap_request()
        try:
            response = self._sync().get(url, headers=headers)
        except Exception as exc:
            # Never fall back to an unsigned or v1 request — surface the outage.
            raise OpenBoxNetworkError(
                f"Identity bootstrap failed: could not reach OpenBox Core at {url} ({exc})."
            ) from exc

        document = parse_bootstrap_response(response.status_code, response.content)
        # Raises on mismatch — no governed request is ever sent after this point.
        assert_private_key_matches_document(private_key_pem, document)

        # Published together, in one step, so no observer can ever see the
        # document from one credential alongside the signing key of another.
        self._identity = self._identity_from_document(document, private_key_pem)
        self._bootstrap_document = document
        logger.info(
            "OpenBox identity bootstrap succeeded (version %s, agent %s, kid %s, "
            "thumbprint matched)",
            document.bootstrap_version,
            document.openbox_agent_id,
            document.okta.credential_kid,
        )
        return document

    async def _arun_bootstrap(self) -> IdentityBootstrapDocument:
        """Async twin of :meth:`_run_bootstrap`, with identical ordering."""
        from .bootstrap import assert_private_key_matches_document, parse_bootstrap_response
        from .identity_okta import load_rsa_pkcs8_private_key

        private_key_pem = self._okta_bootstrap_private_key
        if not private_key_pem:
            raise OpenBoxConfigError("No Okta identity is configured for this client.")

        load_rsa_pkcs8_private_key(private_key_pem)

        url, headers = self._bootstrap_request()
        try:
            response = await self._async().get(url, headers=headers)
        except Exception as exc:
            raise OpenBoxNetworkError(
                f"Identity bootstrap failed: could not reach OpenBox Core at {url} ({exc})."
            ) from exc

        document = parse_bootstrap_response(response.status_code, response.content)
        assert_private_key_matches_document(private_key_pem, document)

        # Published together, in one step, so no observer can ever see the
        # document from one credential alongside the signing key of another.
        self._identity = self._identity_from_document(document, private_key_pem)
        self._bootstrap_document = document
        logger.info(
            "OpenBox identity bootstrap succeeded (version %s, agent %s, kid %s, "
            "thumbprint matched)",
            document.bootstrap_version,
            document.openbox_agent_id,
            document.okta.credential_kid,
        )
        return document

    def _ensure_okta_identity(self) -> None:
        """Resolve the v2 identity, bootstrapping once if needed (sync).

        Concurrent callers serialize on a lock and only the first performs the
        fetch. A failure propagates and leaves the identity unresolved, so a later
        request may retry a transient outage.
        """
        if isinstance(self._identity, OktaAgentIdentity) or not self._okta_bootstrap_private_key:
            return
        with self._bootstrap_lock:
            # Re-check inside the lock: a racing caller may have finished already.
            if isinstance(self._identity, OktaAgentIdentity):
                return
            self._run_bootstrap()

    async def _aensure_okta_identity(self) -> None:
        """Async twin of :meth:`_ensure_okta_identity`."""
        if isinstance(self._identity, OktaAgentIdentity) or not self._okta_bootstrap_private_key:
            return
        async with self._abootstrap_lock:
            if isinstance(self._identity, OktaAgentIdentity):
                return
            await self._arun_bootstrap()

    def refresh_identity_metadata(self) -> IdentityBootstrapDocument:
        """Re-fetch identity metadata from Core and replace the cached copy (sync).

        For long-running agents whose selected credential changed. The private-key
        thumbprint is re-verified BEFORE anything is replaced, so a refresh that
        discovers a rotated-away credential raises and leaves the client on its
        previous (still self-consistent) identity rather than adopting metadata
        this runtime cannot sign for.

        Explicit on purpose. The client never refreshes automatically after a
        signature, binding, or credential error: rotation may have selected a new
        public key while this process still holds the old private key, so a blind
        refresh-and-replay would hide the real problem and could not repair it.
        """
        if not self._okta_bootstrap_private_key:
            raise OpenBoxConfigError(
                "refresh_identity_metadata() requires identity bootstrap mode; this "
                "client was constructed with explicit Okta identity configuration."
            )
        # Same lock as the first bootstrap: without it, a refresh racing an
        # in-flight first bootstrap double-fetches, and whichever finishes last
        # wins — which could leave identity_metadata() reporting one credential
        # while requests sign with another.
        with self._bootstrap_lock:
            return self._run_bootstrap()

    async def arefresh_identity_metadata(self) -> IdentityBootstrapDocument:
        """Async twin of :meth:`refresh_identity_metadata`."""
        if not self._okta_bootstrap_private_key:
            raise OpenBoxConfigError(
                "arefresh_identity_metadata() requires identity bootstrap mode; this "
                "client was constructed with explicit Okta identity configuration."
            )
        async with self._abootstrap_lock:
            return await self._arun_bootstrap()

    # ── Request preparation ───────────────────────────────────────────────

    def _prepared(
        self,
        method: str,
        v1_path: str,
        v2_path: str,
        payload: dict | None,
        *,
        v3_path: str | None = None,
    ) -> tuple[str, dict, bytes]:
        """Build ``(url, headers, body)`` for the version selected by identity type.

        In bootstrap mode the identity is resolved here, on the first request that
        needs it — the one thing standing between an unresolved v2 client and a
        request. It raises rather than proceeding unsigned.
        """
        workload_token = self._ensure_workload_token()
        if workload_token is None:
            self._ensure_okta_identity()
        return self._build_prepared(
            method,
            v1_path,
            v2_path,
            payload,
            v3_path=v3_path,
            workload_token=workload_token,
        )

    async def _aprepared(
        self,
        method: str,
        v1_path: str,
        v2_path: str,
        payload: dict | None,
        *,
        v3_path: str | None = None,
    ) -> tuple[str, dict, bytes]:
        """Async twin of :meth:`_prepared`."""
        workload_token = await self._aensure_workload_token()
        if workload_token is None:
            await self._aensure_okta_identity()
        return self._build_prepared(
            method,
            v1_path,
            v2_path,
            payload,
            v3_path=v3_path,
            workload_token=workload_token,
        )

    def _build_prepared(
        self,
        method: str,
        v1_path: str,
        v2_path: str,
        payload: dict | None,
        *,
        v3_path: str | None = None,
        workload_token: str | None = None,
    ) -> tuple[str, dict, bytes]:
        """Sign and build the request. Performs no I/O.

        An ``OktaAgentIdentity`` routes to ``v2_path`` and signs a v2
        assertion; any other identity (``AgentIdentity`` or ``None``) routes
        to ``v1_path`` — this is the ONLY branch point for endpoint version,
        so there is no code path that can retry a v2 call against v1 or vice
        versa (proposal §13.3).
        """
        if workload_token is not None:
            if v3_path is None:
                raise OpenBoxConfigError("This operation does not support workload authentication.")
            from .serialization import serialize_body
            from .workload_identity import WORKLOAD_TOKEN_HEADER

            headers = build_auth_headers(
                self._api_key,
                sdk_version=self._sdk_version,
                sdk_engine=self._sdk_engine,
                sdk_language=self._sdk_language,
            )
            headers[WORKLOAD_TOKEN_HEADER] = workload_token
            return f"{self._api_url}{v3_path}", headers, serialize_body(payload)

        if isinstance(self._identity, OktaAgentIdentity):
            headers, body = prepare_okta_signed_request(
                method,
                v2_path,
                payload,
                api_key=self._api_key,
                identity=self._identity,
                sdk_version=self._sdk_version,
                sdk_engine=self._sdk_engine,
                sdk_language=self._sdk_language,
            )
            return f"{self._api_url}{v2_path}", headers, body

        headers, body = prepare_signed_request(
            method,
            v1_path,
            payload,
            api_key=self._api_key,
            identity=self._identity,
            sdk_version=self._sdk_version,
            sdk_engine=self._sdk_engine,
            sdk_language=self._sdk_language,
        )
        return f"{self._api_url}{v1_path}", headers, body

    def _classify_auth_failure(self, response: Any, *, signed: bool) -> Exception:
        """Build the exception for a 401/403 response.

        A machine reason code is only attributed to a SIGNED request (v1 DID
        or v2 Okta assertion) — an API-key-only request gets the generic
        message. ``signed`` is explicit (not read from ``self._identity``)
        because a transition-preflight call always signs with a candidate
        identity regardless of this client's own configured mode.
        """
        reason_code = _extract_reason_code(response.content) if signed else None
        if reason_code:
            return map_signing_error(reason_code)
        return OpenBoxAuthError(
            f"Authentication rejected (HTTP {response.status_code}). "
            "Check your API key at dashboard.openbox.ai"
        )

    # ── Evaluate ──────────────────────────────────────────────────────────

    def evaluate(self, payload: dict, *, request_id: str | None = None) -> EvaluationResult:
        """POST a governance event; parse the verdict.

        A refusal (401/402/403 or ``refusal: true``) raises
        ``GovernanceRefusedError`` regardless of ``on_api_error``. An outage
        is retried within the timeout budget, then follows ``on_api_error``:
        fail_open returns a ``fallback_used=True`` ALLOW (logged at ERROR).
        A malformed 2xx returns a BLOCK (logged at ERROR) in every mode.

        ``request_id`` is sent as ``X-Request-ID``, the key Core meters the
        evaluation under; it defaults to one value per call (shared by its
        retries). Pass a stable one to have re-sends of the same event —
        across calls — billed once.
        """
        if _closes_session(payload):
            _drain_provenance(payload)  # before the retry budget starts
        idempotency_key = uuid.uuid4().hex
        payload = _snapshot(payload)
        # Identity/token I/O happens on this first prepare, outside the budget.
        first: tuple[str, dict, bytes] | None = self._prepared(
            "POST", EVALUATE_PATH, EVALUATE_PATH_V2, payload, v3_path=EVALUATE_PATH_V3
        )

        http = self._sync()

        def send(attempt_timeout: Any) -> Any:
            nonlocal first
            # Re-signed per attempt: v1 nonces and v2 jtis are single-use.
            try:
                url, headers, body = first or self._prepared(
                    "POST", EVALUATE_PATH, EVALUATE_PATH_V2, payload, v3_path=EVALUATE_PATH_V3
                )
            except Exception as exc:
                raise _credential_failure(exc) from exc
            first = None
            headers[IDEMPOTENCY_HEADER] = idempotency_key
            headers[REQUEST_ID_HEADER] = request_id or idempotency_key
            return _post_and_read(
                http, url, content=body, headers=headers, timeout=attempt_timeout
            )

        try:
            # Each attempt is shaped by the client's OWN timeout (a subclass
            # may configure its own httpx.Timeout in _sync/_async); retries are
            # budgeted on the configured evaluate timeout, never on a wider
            # field of that shape such as a long read floor.
            response = send_with_outage_retry(send, http.timeout, budget_seconds=self._timeout)
        except GovernanceAPIError as e:
            failure = str(e)
        else:
            rejected = self._rejected_request(response)
            if rejected is None:
                return self._parse_evaluate_response(response)
            failure = rejected
        result = self._network_failure(failure)
        self._report_fallback(result)
        return result

    async def aevaluate(
        self, payload: dict, *, request_id: str | None = None
    ) -> EvaluationResult:
        """Async :meth:`evaluate`."""
        if _closes_session(payload):
            await asyncio.to_thread(_drain_provenance, payload)
        idempotency_key = uuid.uuid4().hex
        payload = _snapshot(payload)
        first: tuple[str, dict, bytes] | None = await self._aprepared(
            "POST", EVALUATE_PATH, EVALUATE_PATH_V2, payload, v3_path=EVALUATE_PATH_V3
        )

        http = self._async()

        async def send(attempt_timeout: Any) -> Any:
            nonlocal first
            try:
                url, headers, body = first or await self._aprepared(
                    "POST", EVALUATE_PATH, EVALUATE_PATH_V2, payload, v3_path=EVALUATE_PATH_V3
                )
            except Exception as exc:
                raise _credential_failure(exc) from exc
            first = None
            headers[IDEMPOTENCY_HEADER] = idempotency_key
            headers[REQUEST_ID_HEADER] = request_id or idempotency_key
            return await _apost_and_read(
                http, url, content=body, headers=headers, timeout=attempt_timeout
            )

        try:
            response = await asend_with_outage_retry(
                send, http.timeout, budget_seconds=self._timeout
            )
        except GovernanceAPIError as e:
            failure = str(e)
        else:
            rejected = self._rejected_request(response)
            if rejected is None:
                return self._parse_evaluate_response(response)
            failure = rejected
        result = self._network_failure(failure)
        outcome = self._call_on_fallback(result)
        if outcome is not None:
            await self._await_on_fallback(outcome)
        return result

    def _rejected_request(self, response: Any) -> str | None:
        """Refusal → raise; 2xx → None (a verdict to parse); other → the
        failure reason ``on_api_error`` applies to."""
        self._raise_if_refused(response)
        if 200 <= response.status_code < 300:
            return None
        # 400/404/409/413/422 (and any 1xx/3xx): the same request fails the
        # same way — not retried.
        return f"Governance API rejected the request: {status_detail(response)}"

    def _parse_evaluate_response(self, response: Any) -> EvaluationResult:
        try:
            data = response.json()
        except Exception:
            data = None
        verdict = parse_wire_verdict(data)
        result: EvaluationResult | None = None
        if verdict is not None:
            try:
                result = EvaluationResult.from_dict(data)
            except Exception:
                # A valid verdict next to a malformed side field (e.g. a
                # non-object guardrails_result): the raw error would escape to
                # callers that turn unexpected errors into fail-open.
                result = None
        if verdict is None or result is None:
            # A 2xx without a usable verdict is a contract violation, not an
            # outage: the loose parser would read it as ALLOW, and fail_open
            # would let schema drift switch governance off. Block, loudly.
            problem = "no valid verdict" if verdict is None else "malformed fields"
            reason = (
                f"Governance API returned a malformed response ({problem}): "
                f"HTTP {response.status_code} {response.text[:200]!r}"
            )
            logger.error("OpenBox governance contract violation — action blocked: %s", reason)
            # raw names the verdict: callers that rebuild a result from raw
            # (raw.setdefault("verdict", ...)) must never see the bad value.
            return EvaluationResult(
                verdict=Verdict.BLOCK,
                reason=reason,
                raw={"verdict": Verdict.BLOCK.value, "reason": reason, "malformed_response": True},
            )
        # parse_wire_verdict is the one source of truth for the verdict; the
        # lenient from_dict only fills the other fields.
        result.verdict = verdict
        if result.verdict.should_stop():
            logger.info(f"Governance blocked: {result.reason} (policy: {result.policy_id})")
        return result

    def _raise_if_refused(self, response: Any) -> None:
        """Raise ``GovernanceRefusedError`` when Core refused the request.

        Ignores ``on_api_error`` by design: a refusal is a decision, not an
        outage. A 401/403 raises ``GovernanceAuthRefusedError`` — also the
        ``OpenBoxAuthError``/``OpenBoxSigningError`` 1.4.0 raised — chains
        the SDK's typed auth error as ``__cause__`` and appends its guidance.
        """
        status = response.status_code
        cause = None
        if status in (401, 403):
            cause = self._classify_auth_failure(
                response,
                signed=self._identity is not None or self._workload_document is not None,
            )
        refusal = classify_refusal(
            status,
            response.content,
            detail=str(cause) if cause is not None else None,
            signing_reason_code=(
                cause.reason_code if isinstance(cause, OpenBoxSigningError) else None
            ),
        )
        if refusal is None:
            return
        _log_failure("OpenBox Core refused the request — action blocked: %s", refusal.reason)
        raise refusal from cause

    def _network_failure(self, reason: str) -> EvaluationResult:
        """Apply the on_api_error policy to an outage or request error."""
        if self._on_api_error == "fail_closed":
            _log_failure(
                "OpenBox governance unavailable — action blocked (fail_closed): %s", reason
            )
            raise GovernanceAPIError(reason)
        _log_failure(FAIL_OPEN_LOG_MESSAGE, reason)
        return EvaluationResult.fallback_allow(reason)

    def _call_on_fallback(self, result: EvaluationResult) -> Awaitable[Any] | None:
        """Call ``on_fallback`` with a fail-open ALLOW this client decided —
        never with a verdict parsed from Core, whose own ``fallback_used`` can
        accompany a BLOCK. Returns the awaitable an async callback produced
        (the caller awaits or schedules it), else None. A callback that raises
        ``Exception`` is logged and ignored."""
        if self._on_fallback is None or _TELEMETRY_ONLY.get():
            return None
        try:
            outcome = self._on_fallback(result)
        except Exception:
            logger.exception("OpenBox on_fallback callback raised; ignoring it")
            return None
        return outcome if inspect.isawaitable(outcome) else None

    @staticmethod
    async def _await_on_fallback(outcome: Awaitable[Any]) -> None:
        try:
            await outcome
        except Exception:
            logger.exception("OpenBox on_fallback callback raised; ignoring it")

    def _report_fallback(self, result: EvaluationResult) -> None:
        """Sync-path ``on_fallback``: an async callback is scheduled on the
        running event loop (kept referenced until done), or run to completion
        when this thread has none."""
        outcome = self._call_on_fallback(result)
        if outcome is None:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            asyncio.run(self._await_on_fallback(outcome))
            return
        task = loop.create_task(self._await_on_fallback(outcome))
        self._fallback_tasks.add(task)
        task.add_done_callback(self._fallback_tasks.discard)

    # ── Approval polling ──────────────────────────────────────────────────

    def poll_approval(
        self, workflow_id: str, run_id: str, activity_id: str
    ) -> ApprovalResult | None:
        """Poll HITL approval status once.

        A refusal (401/402/403 or ``refusal: true``) always raises
        ``GovernanceRefusedError`` — it must never be laundered into "still
        pending". A genuine network/transport failure or other non-200 still
        returns ``None`` (callers treat that as still-pending and retry)."""
        payload = {"workflow_id": workflow_id, "run_id": run_id, "activity_id": activity_id}
        url, headers, body = self._prepared(
            "POST", APPROVAL_PATH, APPROVAL_PATH_V2, payload, v3_path=APPROVAL_PATH_V3
        )
        try:
            response = _post_and_read(self._sync(), url, content=body, headers=headers)
        except Exception as e:
            logger.warning(f"Failed to poll approval status: {e}")
            return None
        return self._parse_approval_response(response)

    async def apoll_approval(
        self, workflow_id: str, run_id: str, activity_id: str
    ) -> ApprovalResult | None:
        """Async :meth:`poll_approval`."""
        payload = {"workflow_id": workflow_id, "run_id": run_id, "activity_id": activity_id}
        url, headers, body = await self._aprepared(
            "POST", APPROVAL_PATH, APPROVAL_PATH_V2, payload, v3_path=APPROVAL_PATH_V3
        )
        try:
            response = await _apost_and_read(self._async(), url, content=body, headers=headers)
        except Exception as e:
            logger.warning(f"Failed to poll approval status: {e}")
            return None
        return self._parse_approval_response(response)

    def _parse_approval_response(self, response: Any) -> ApprovalResult | None:
        # A refusal must never be laundered into "still pending" and polled
        # until the approval window expires.
        self._raise_if_refused(response)
        if response.status_code != 200:
            logger.warning(f"Failed to get approval status: HTTP {response.status_code}")
            return None
        try:
            data = response.json()
        except Exception as e:
            logger.warning(f"Failed to parse approval response: {e}")
            return None
        check_expiration(data)
        return ApprovalResult.from_dict(data)

    # ── Auth validation ───────────────────────────────────────────────────

    def validate_api_key(self) -> bool:
        """GET the version-appropriate auth-validate route (signed when
        identity is configured).

        Returns True on success. Raises OpenBoxAuthError / OpenBoxSigningError
        on 401/403, OpenBoxNetworkError on connectivity failure.
        """
        url, headers, _ = self._prepared(
            "GET", AUTH_VALIDATE_PATH, AUTH_VALIDATE_PATH_V2, None, v3_path=AUTH_VALIDATE_PATH_V3
        )
        try:
            response = self._sync().get(url, headers=headers)
        except Exception as e:
            raise OpenBoxNetworkError(f"Cannot reach OpenBox Core at {self._api_url}: {e}") from e
        return self._parse_auth_response(response)

    async def avalidate_api_key(self) -> bool:
        """Async :meth:`validate_api_key`."""
        url, headers, _ = await self._aprepared(
            "GET", AUTH_VALIDATE_PATH, AUTH_VALIDATE_PATH_V2, None, v3_path=AUTH_VALIDATE_PATH_V3
        )
        try:
            response = await self._async().get(url, headers=headers)
        except Exception as e:
            raise OpenBoxNetworkError(f"Cannot reach OpenBox Core at {self._api_url}: {e}") from e
        return self._parse_auth_response(response)

    def _parse_auth_response(self, response: Any) -> bool:
        if response.status_code == 200:
            return True
        if response.status_code in (401, 403):
            raise self._classify_auth_failure(
                response,
                signed=self._identity is not None or self._workload_document is not None,
            )
        raise OpenBoxNetworkError(
            f"Cannot reach OpenBox Core at {self._api_url}: HTTP {response.status_code}"
        )

    # ── Source-authenticated handoff (proposal §13.2/§15.1) ────────────────

    def emit_handoff(self, target_agent_id: str, reason: str | None = None) -> dict[str, Any]:
        """POST a source-authenticated handoff.

        This client's configured identity is always ``from_agent``;
        ``target_agent_id`` names the receiving OpenBox agent. Routes to
        :data:`HANDOFF_PATH` (v1, OpenBox DID) or :data:`HANDOFF_PATH_V2`
        (v2, Okta AI Agent) by identity type, same as :meth:`evaluate`.

        Raises ``OpenBoxConfigError`` for inferred unsigned mode (no
        identity configured) — there is no source to prove, so this never
        silently falls back to the legacy receiver-authenticated governance
        handoff event; un-upgraded callers keep using that event directly.
        """
        payload = self._handoff_payload(target_agent_id, reason)
        url, headers, body = self._prepared(
            "POST", HANDOFF_PATH, HANDOFF_PATH_V2, payload, v3_path=HANDOFF_PATH_V3
        )
        try:
            response = self._sync().post(url, content=body, headers=headers)
        except Exception as e:
            raise OpenBoxNetworkError(f"Cannot reach OpenBox Core at {self._api_url}: {e}") from e
        return self._parse_handoff_response(response)

    async def aemit_handoff(
        self, target_agent_id: str, reason: str | None = None
    ) -> dict[str, Any]:
        """Async :meth:`emit_handoff`."""
        payload = self._handoff_payload(target_agent_id, reason)
        url, headers, body = await self._aprepared(
            "POST", HANDOFF_PATH, HANDOFF_PATH_V2, payload, v3_path=HANDOFF_PATH_V3
        )
        try:
            response = await self._async().post(url, content=body, headers=headers)
        except Exception as e:
            raise OpenBoxNetworkError(f"Cannot reach OpenBox Core at {self._api_url}: {e}") from e
        return self._parse_handoff_response(response)

    def _handoff_payload(self, target_agent_id: str, reason: str | None) -> dict[str, Any]:
        # `not self._is_v2`, never `self._identity is None` alone: in bootstrap
        # mode the Okta identity is not resolved until the first request needs
        # it, so testing only the resolved field here would reject a correctly
        # configured okta_ai_agent client whose first call happens to be a
        # handoff — and would tell the operator to provision an identity they
        # already have. Worse, this guard runs BEFORE _prepared(), so the
        # bootstrap that would have populated _identity never even starts.
        if self._identity is None and not self._is_v2 and not self._workload_private_key:
            raise OpenBoxConfigError(
                "Cannot emit a source-authenticated handoff without a configured "
                "identity (openbox_did or okta_ai_agent) — inferred unsigned mode "
                "has no source to prove. Provision an identity first; un-upgraded "
                "callers keep using the legacy receiver-authenticated governance "
                "handoff event."
            )
        payload: dict[str, Any] = {"target_agent_id": target_agent_id}
        if reason is not None:
            payload["reason"] = reason
        return payload

    def _parse_handoff_response(self, response: Any) -> dict[str, Any]:
        if response.status_code in (401, 403):
            raise self._classify_auth_failure(
                response,
                signed=self._identity is not None or self._workload_document is not None,
            )
        if response.status_code >= 400:
            raise GovernanceAPIError(f"Handoff request failed: HTTP {response.status_code}")
        try:
            return response.json()
        except Exception as e:
            raise GovernanceAPIError(f"Handoff response unparseable: {e}") from e

    # ── Transition preflight (proposal §13.5; contract §4.1) ────────────────
    #
    # Both helpers sign with the EXPLICIT candidate_identity ONLY — never
    # this client's active identity — even when the client happens to be
    # configured with the same kind of identity. See identity_transitions.py.

    def validate_okta_identity_transition(
        self,
        transition_id: str,
        challenge: str,
        *,
        candidate_identity: OktaAiAgentIdentityConfig | None = None,
    ) -> dict[str, Any]:
        """Prove possession of a candidate Okta credential for a prepared
        method-transition intent (contract §4.1; proposal §13.5)."""
        path, headers, body = build_okta_transition_proof_request(
            transition_id,
            challenge,
            api_key=self._api_key,
            candidate_identity=candidate_identity,
            sdk_version=self._sdk_version,
            sdk_engine=self._sdk_engine,
            sdk_language=self._sdk_language,
        )
        return self._send_transition_proof(path, headers, body)

    async def avalidate_okta_identity_transition(
        self,
        transition_id: str,
        challenge: str,
        *,
        candidate_identity: OktaAiAgentIdentityConfig | None = None,
    ) -> dict[str, Any]:
        """Async :meth:`validate_okta_identity_transition`."""
        path, headers, body = build_okta_transition_proof_request(
            transition_id,
            challenge,
            api_key=self._api_key,
            candidate_identity=candidate_identity,
            sdk_version=self._sdk_version,
            sdk_engine=self._sdk_engine,
            sdk_language=self._sdk_language,
        )
        return await self._asend_transition_proof(path, headers, body)

    def validate_openbox_did_identity_transition(
        self,
        transition_id: str,
        challenge: str,
        *,
        candidate_identity: OpenBoxDidIdentityConfig | None = None,
    ) -> dict[str, Any]:
        """Prove possession of a fresh candidate OpenBox DID key for a
        reverse-transition intent (proposal §9.4/§13.5)."""
        path, headers, body = build_openbox_did_transition_proof_request(
            transition_id,
            challenge,
            api_key=self._api_key,
            candidate_identity=candidate_identity,
            sdk_version=self._sdk_version,
            sdk_engine=self._sdk_engine,
            sdk_language=self._sdk_language,
        )
        return self._send_transition_proof(path, headers, body)

    async def avalidate_openbox_did_identity_transition(
        self,
        transition_id: str,
        challenge: str,
        *,
        candidate_identity: OpenBoxDidIdentityConfig | None = None,
    ) -> dict[str, Any]:
        """Async :meth:`validate_openbox_did_identity_transition`."""
        path, headers, body = build_openbox_did_transition_proof_request(
            transition_id,
            challenge,
            api_key=self._api_key,
            candidate_identity=candidate_identity,
            sdk_version=self._sdk_version,
            sdk_engine=self._sdk_engine,
            sdk_language=self._sdk_language,
        )
        return await self._asend_transition_proof(path, headers, body)

    def prove_workload_identity_transition(
        self,
        transition_id: str,
        *,
        candidate_private_key: str | None = None,
    ) -> dict[str, Any]:
        """Prove a prepared Keycloak service-account candidate.

        This operation uses the stable agent API key plus a one-minute
        private-key assertion. It does not activate the candidate and never
        stores the candidate key in client state.
        """
        from .serialization import serialize_body
        from .workload_identity import (
            build_private_key_jwt,
            parse_workload_transition_bootstrap_response,
        )

        private_key = candidate_private_key or self._workload_private_key
        if not private_key:
            raise OpenBoxConfigError(
                "prove_workload_identity_transition() requires the candidate private key."
            )
        headers = build_auth_headers(
            self._api_key,
            sdk_version=self._sdk_version,
            sdk_engine=self._sdk_engine,
            sdk_language=self._sdk_language,
        )
        try:
            bootstrap = self._sync().get(
                f"{self._api_url}{WORKLOAD_TRANSITION_BOOTSTRAP_PATH_V3}",
                params={"transition_id": transition_id},
                headers=headers,
            )
        except Exception as exc:
            raise OpenBoxNetworkError(
                f"Cannot reach OpenBox Core at {self._api_url}: {exc}"
            ) from exc
        document = parse_workload_transition_bootstrap_response(
            bootstrap.status_code, bootstrap.content
        )
        if document.transition_id != transition_id.lower():
            raise OpenBoxConfigError(
                "Workload transition bootstrap did not match the requested transition."
            )
        assertion = build_private_key_jwt(
            private_key,
            document,
            key_label=(
                "candidate_private_key" if candidate_private_key else "workload_private_key"
            ),
        )
        body = serialize_body(
            {"transition_id": document.transition_id, "client_assertion": assertion}
        )
        try:
            response = self._sync().post(
                f"{self._api_url}{WORKLOAD_TRANSITION_PROOF_PATH_V3}",
                content=body,
                headers=headers,
            )
        except Exception as exc:
            raise OpenBoxNetworkError(
                f"Cannot reach OpenBox Core at {self._api_url}: {exc}"
            ) from exc
        return self._parse_transition_proof_response(response)

    async def aprove_workload_identity_transition(
        self,
        transition_id: str,
        *,
        candidate_private_key: str | None = None,
    ) -> dict[str, Any]:
        """Async :meth:`prove_workload_identity_transition`."""
        from .serialization import serialize_body
        from .workload_identity import (
            build_private_key_jwt,
            parse_workload_transition_bootstrap_response,
        )

        private_key = candidate_private_key or self._workload_private_key
        if not private_key:
            raise OpenBoxConfigError(
                "aprove_workload_identity_transition() requires the candidate private key."
            )
        headers = build_auth_headers(
            self._api_key,
            sdk_version=self._sdk_version,
            sdk_engine=self._sdk_engine,
            sdk_language=self._sdk_language,
        )
        try:
            bootstrap = await self._async().get(
                f"{self._api_url}{WORKLOAD_TRANSITION_BOOTSTRAP_PATH_V3}",
                params={"transition_id": transition_id},
                headers=headers,
            )
        except Exception as exc:
            raise OpenBoxNetworkError(
                f"Cannot reach OpenBox Core at {self._api_url}: {exc}"
            ) from exc
        document = parse_workload_transition_bootstrap_response(
            bootstrap.status_code, bootstrap.content
        )
        if document.transition_id != transition_id.lower():
            raise OpenBoxConfigError(
                "Workload transition bootstrap did not match the requested transition."
            )
        assertion = build_private_key_jwt(
            private_key,
            document,
            key_label=(
                "candidate_private_key" if candidate_private_key else "workload_private_key"
            ),
        )
        body = serialize_body(
            {"transition_id": document.transition_id, "client_assertion": assertion}
        )
        try:
            response = await self._async().post(
                f"{self._api_url}{WORKLOAD_TRANSITION_PROOF_PATH_V3}",
                content=body,
                headers=headers,
            )
        except Exception as exc:
            raise OpenBoxNetworkError(
                f"Cannot reach OpenBox Core at {self._api_url}: {exc}"
            ) from exc
        return self._parse_transition_proof_response(response)

    def _send_transition_proof(self, path: str, headers: dict, body: bytes) -> dict[str, Any]:
        url = f"{self._api_url}{path}"
        try:
            response = self._sync().post(url, content=body, headers=headers)
        except Exception as e:
            raise OpenBoxNetworkError(f"Cannot reach OpenBox Core at {self._api_url}: {e}") from e
        return self._parse_transition_proof_response(response)

    async def _asend_transition_proof(
        self, path: str, headers: dict, body: bytes
    ) -> dict[str, Any]:
        url = f"{self._api_url}{path}"
        try:
            response = await self._async().post(url, content=body, headers=headers)
        except Exception as e:
            raise OpenBoxNetworkError(f"Cannot reach OpenBox Core at {self._api_url}: {e}") from e
        return self._parse_transition_proof_response(response)

    def _parse_transition_proof_response(self, response: Any) -> dict[str, Any]:
        # Preflight always signs with a candidate identity, regardless of
        # this client's own configured mode — so a reason code always
        # applies here (unlike evaluate/approval/validate, where signed=
        # tracks self._identity).
        if response.status_code in (401, 403):
            raise self._classify_auth_failure(response, signed=True)
        if response.status_code >= 400:
            raise GovernanceAPIError(f"Transition proof rejected: HTTP {response.status_code}")
        try:
            return response.json()
        except Exception as e:
            raise GovernanceAPIError(f"Transition proof response unparseable: {e}") from e
