# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.6.0] - 2026-12-30

### Added
- OpenRouter routing provenance, **off by default**. Turn it on with
  `OPENBOX_OPENROUTER_PROVENANCE=true` or
  `InstrumentationConfig(openrouter_provenance_enabled=True)`. **Each OpenRouter
  call then costs one extra metered evaluation** (three instead of two). After a
  governed `httpx` call to `openrouter.ai`
  completes inside an activity, the SDK sends an `llm_provenance` span carrying
  the generation id, upstream provider, served model, cost, token usage, finish
  reason and requested-vs-honored routing (`gen_ai.*`, `openbox.routing.*`,
  `openbox.model.*`). It looks up OpenRouter's generation record within a fixed
  12-second budget (`LOOKUP_BUDGET_SECONDS`, retries included, counted from the
  end of the model call) and otherwise sends the provenance in the completion
  response itself. A rejected lookup (401/403/5xx) is logged with its status.
  Lookups run on a small pool of daemon threads, so process exit never waits on
  one. Nothing is looked up when `completed_telemetry_enabled` is off. When Core
  refuses or misses the span, that is logged as undelivered telemetry at WARNING,
  since no action depended on it.
- `HookType.LLM_PROVENANCE`.

### Changed
- `EvaluationClient.evaluate` / `aevaluate` wait for the closing session's own
  pending provenance lookups before sending `WorkflowCompleted` or
  `WorkflowFailed` (bounded by `DRAIN_TIMEOUT_SECONDS`, longer than the lookup
  budget), since Core drops spans that arrive after the session closes. Other
  sessions' lookups are not waited on. `OpenBoxRuntime.close()` drains the rest.

## [1.5.0] - 2026-12-08

### Fixed
- **A Core refusal always blocks (PROD-926).** HTTP 401/402/403 — or any body
  with `refusal: true` — on evaluate or approval polling now raises
  `GovernanceRefusedError` (a `GovernanceBlockedError`) carrying Core's
  `message`, `refusal_reason`, status and `upgrade_url`, whatever
  `on_api_error` says. Previously a 402 (evaluation cap reached, invalid
  licence) went down the `on_api_error` path and, under the default
  `fail_open`, the action ran ungoverned. Refusals are never retried. Hook and
  lifecycle paths route the refusal through the adapter, so frameworks raise
  their native, non-retryable block.
- **Outages retry before `on_api_error` applies (PROD-293).** A timeout,
  network error or 5xx on evaluate is retried up to 3 attempts with backoff,
  inside the existing `timeout_seconds`. The first attempt gets the whole
  timeout, so a slow but healthy Core answers exactly as before; retries only
  use what is left, so they follow fast failures (connection refused/reset,
  5xx) and never stretch the worst-case latency. Each attempt is re-signed (nonces/jtis are
  single-use) and every attempt of one evaluation sends the same
  `Idempotency-Key`, so Core answers a retry of an already-applied event with
  the original verdict instead of recording it twice. The event is copied when
  `evaluate`/`aevaluate` is called, so every attempt sends the same body bytes
  even if the caller changes the payload in between. Other 4xx (400, 404,
  409, 413, 422) are not retried.
- **A fail-open is never silent (PROD-293).** Every fail-open logs at ERROR
  (`OpenBox governance unavailable — action allowed without policy evaluation
  (fail_open): <status or error class>: <Core message>`) and calls the
  `on_fallback` callback (`OpenBoxConfig.on_fallback` /
  `EvaluationClient(on_fallback=...)`) with the fallback result. The callback
  may be `async`: `aevaluate` awaits it, `evaluate` schedules it on the running
  event loop or runs it to completion when there is none. A callback that
  raises `Exception` is logged and never changes the outcome. A verdict from
  Core never triggers it, even one that says `fallback_used: true` (Core sets
  that when one of its own checks fell back, also on a BLOCK); the field stays
  readable on the result.
- **A malformed 200 blocks (PROD-293).** A 2xx evaluate response is parsed by
  one strict parser, `openbox_core.contracts.results.parse_wire_verdict`, whose
  verdict is the one returned. Exact values only: `verdict` must be exactly
  `allow`, `constrain`, `require_approval`, `block` or `halt` — no trimming,
  case folding or aliases, and null is not a value. Only a body with no
  `verdict` key at all (a Core older than 2026-01-23 sent `action` alone) falls
  back to `action`, and only when it is exactly one of those five or
  `continue`/`stop`/`require-approval`. Anything else — not a JSON object, a
  padded `" block "`, `"Block"`, `{"verdict": null, "action": "continue"}` — is a
  contract violation: logged at ERROR, a BLOCK under every `on_api_error`, and
  no `on_fallback`. It used to read as a silent ALLOW, even under
  `fail_closed`. `EvaluationResult.from_dict` itself stays lenient. Approval
  answers use the same exact spelling: anything else, a padded `" allow "`
  included, is still pending.
- **A credential failure always blocks.** A failure to obtain or attach
  credentials — signing key error, workload bootstrap or token exchange
  unreachable, rejected or timing out — raises under every `on_api_error`; it
  is never treated as an outage and never becomes a fail-open ALLOW. This now
  also holds on a retry attempt, where any exception while re-attaching
  credentials used to be classified like a network error. Token and bootstrap
  I/O for the first attempt runs before the retry budget starts, so the first
  evaluate request keeps its full timeout.
- **An undecodable 2xx blocks.** A response whose body cannot be decoded (say
  a gzip `Content-Encoding` over bytes that are not gzip, from a broken proxy)
  used to raise `DecodingError`, which was read as "unreachable" and failed
  open. Its status now classifies it: a 2xx is a malformed verdict (BLOCK in
  every mode, logged at ERROR), a 401/402/403 a refusal, a 5xx an outage.
- **A refusal whose body is cut short still blocks (PROD-926).** When reading
  the body of a 401/402/403 failed (connection dropped, read timeout), evaluate
  retried it as an outage and, under `fail_open`, the action ran; an approval
  poll read it as still pending. The status is now kept: `GovernanceRefusedError`
  after one request, on evaluate and approval polling, sync and async. Any other
  status with a cut-short body is still an outage.
- **A valid verdict next to a malformed field blocks.** A 2xx whose verdict
  is valid but whose other fields cannot be read (say a `guardrails_result`
  that is a list or a string) used to raise a raw `AttributeError`, which
  LangGraph 1.2.0's catch-all turns into a fail-open. It is now the same
  malformed-response BLOCK as a missing verdict, in every mode, logged at
  ERROR — even when the verdict is `allow`.
- **An approval that arrives after `max_wait` is not accepted (PROD-926).**
  `ApprovalPoller` read the answer before checking the budget, so an approval
  that came back late still ran the operation. It now raises
  `ApprovalTimeoutError`, sync and async, and no longer sleeps past the budget;
  `max_wait_seconds=0` accepts no decision.
- **`HitlConfig(max_wait_ms=0)` does not wait (PROD-926).** Synchronous hooks
  read 0 as "no limit" and could hold the calling thread forever; the operation
  now fails at once with `ApprovalTimeoutError`. `None` still waits without limit.
- **An approved Core REQUIRE_APPROVAL runs.** `CoreAdapter.handle_approval` and
  the sync hook fallback rejected every REQUIRE_APPROVAL with no
  `approval_id`, before polling — and Core never sends one — so HITL through
  the base adapter always rejected, even when the approver approved. They now
  reject only when there is no approval poller, or when the workflow, run or
  activity id is missing — Core answers 400 to a poll without all three, so
  they reject at once instead of polling for minutes; otherwise they poll by
  those ids. An approved action runs
  once; a rejected or expired one still does not run.
- **The retry budget is the configured evaluate timeout.** `EvaluationClient`
  budgets outage retries on `timeout_seconds`, not on the largest field of its
  `httpx.Timeout`. A subclass with a 60 s read floor and `timeout_seconds=0.5`
  used to get a 60 s budget (3 attempts after a 0.5 s connect timeout); it
  now gets 0.5 s. The first attempt still gets the full timeout shape. The
  helpers take `budget_seconds=` for the same purpose.
- **`timeout=None` works with the retry helpers.** `send_with_outage_retry(send,
  None)` (httpx's "no timeout") no longer crashes; with no budget, only the
  attempt limit bounds the retries.
- **Retries are metered once.** Every evaluate attempt sends `X-Request-ID`, the
  key Core dedupes evaluation metering on: by default one value per call,
  shared by its retries; `evaluate(payload, request_id=...)` /
  `aevaluate(..., request_id=...)` lets a framework SDK pass a stable one for
  re-sends of the same event.
- New public helpers for framework SDKs that keep their own HTTP path:
  `openbox_core.errors.classify_refusal` / `error_body_message` and
  `openbox_core.client.send_with_outage_retry` / `asend_with_outage_retry` /
  `status_detail` / `IDEMPOTENCY_HEADER` / `REQUEST_ID_HEADER` /
  `FAIL_OPEN_LOG_MESSAGE`, so every SDK classifies refusals and retries
  outages the same way.
- Capture streamed text response bodies for sync/async `httpx` and `httpx2`
  requests without consuming the stream ahead of the caller. Emit completed
  telemetry once on EOF, close, or read failure, with bounded body capture and
  the original span/activity identity preserved.

### Changed
- **OpenTelemetry pins widened.** `opentelemetry-api` / `opentelemetry-sdk` now
  `>=1.45.2,<1.46` and the instrumentation packages `>=0.66b2,<0.67b0`
  (were `<1.40` / `<0.61b0` since the scaffold, with no stated reason). The
  old cap forced dependents down to 1.39.1, which carries GHSA-mf5v-w3w3-f6cg
  and GHSA-xcq7-p3pf-p88h.
- On evaluate and approval polling, a 401/403 now raises
  `GovernanceAuthRefusedError`: a `GovernanceRefusedError` that is ALSO an
  `OpenBoxAuthError` — and, for a signed request with a signing reason code,
  `GovernanceSigningRefusedError`, also an `OpenBoxSigningError` carrying
  `reason_code`. Code written against 1.4.0 that catches the old classes keeps
  blocking (published framework SDKs float on this package; LangGraph 1.2.0's
  catch-all would otherwise fail open). The typed auth error is also chained
  as `__cause__`. A 402 or a `refusal: true` body raises plain
  `GovernanceRefusedError`. `validate_api_key`, handoffs and transition
  preflight still raise the typed auth errors.
- A 1xx/3xx evaluate response follows `on_api_error` as a request error; only
  a 2xx is parsed as a verdict.
- A non-httpx exception raised while sending an evaluation (not a timeout,
  network error or 5xx) now propagates instead of becoming a fail-open ALLOW.

## [1.4.0] - 2026-10-02

### Added
- HTTP span capture for `httpx2.Client` and `httpx2.AsyncClient` when `httpx2`
  is installed, alongside `httpx`, using the existing HTTP toggle and OpenBox
  started/completed payload contract.
- **Okta identity bootstrap** — an `okta_ai_agent` runtime now needs only
  `OPENBOX_API_URL`, `OPENBOX_API_KEY`, and `OPENBOX_OKTA_AGENT_PRIVATE_KEY`. The SDK
  fetches the remaining identity metadata (agent id, organization id, deployment id,
  assertion audience, external Okta agent id, credential `kid`, algorithm) from
  `GET /api/v2/auth/bootstrap` on first use and caches it in memory for the lifetime of
  the client. The signed assertion and its verification are unchanged — only how the SDK
  obtains its non-secret configuration.
- Before the first governed request the SDK derives its private key's RFC 7638 public-key
  thumbprint and compares it (constant-time) with the one Core reports for the agent's
  selected credential. A mismatch raises `OpenBoxConfigError` with actionable guidance;
  no governed request is sent.
- `EvaluationClient.refresh_identity_metadata()` / `arefresh_identity_metadata()` for
  long-running agents whose selected credential rotated. The thumbprint is re-verified
  *before* cached metadata is replaced, so a credential rotated to a key this process
  does not hold fails loudly and leaves the client on its previous identity. The client
  never refreshes automatically after an auth failure — a blind retry cannot repair a key
  mismatch and would hide it.
- `EvaluationClient.identity_metadata()` exposes the validated bootstrap document
  (non-secret).
- New modules `openbox_core.bootstrap` and `openbox_core.jwk_thumbprint`.

### Changed
- Okta configuration now resolves into exactly one of three modes, never a blend:
  **bootstrap** (private key only), **legacy explicit** (every metadata field set, works
  unchanged), or **invalid mixed** (only some metadata fields set) — which raises
  `OpenBoxConfigError` naming the offending fields rather than merging stale local values
  over what Core would have supplied.
- `OPENBOX_DEPLOYMENT_ID` is no longer required in bootstrap mode. Core returns its own
  deployment id, which prevents a runtime from signing for one deployment while calling
  another.
- No failure path downgrades to v1, to an unsigned request, or to a different identity
  method. A Core that predates the endpoint (`404`) produces actionable upgrade guidance.

## [1.3.1] - 2026-09-17

### Security
- Require `cryptography>=50,<51` to address CVE-2026-69247. No OpenBox SDK API or
  runtime behavior changes are included in this patch release.

## [1.3.0] - 2026-07-30

### Added
- v2 (Okta AI Agent) identity verification support, alongside existing v1 (OpenBox DID)
  and inferred `legacy_unsigned` support: tagged identity configuration
  (`OpenBoxDidIdentityConfig` / `OktaAiAgentIdentityConfig` in
  `openbox_core.identity_types`), RS256 assertion signing
  (`openbox_core.identity_okta`), and version-aware endpoint selection —
  `okta_ai_agent` identities route to `/api/v2/governance/evaluate`,
  `/api/v2/governance/approval`, `GET /api/v2/auth/validate`, and
  `/api/v2/handoffs`; there is no cross-version retry.
- New env vars: `OPENBOX_AGENT_IDENTITY_METHOD`, `OPENBOX_OKTA_AGENT_ID`,
  `OPENBOX_OKTA_AGENT_KEY_ID`, `OPENBOX_OKTA_AGENT_PRIVATE_KEY`,
  `OPENBOX_OKTA_AGENT_ALGORITHM`, `OPENBOX_AGENT_ID`, `OPENBOX_ORGANIZATION_ID`,
  `OPENBOX_DEPLOYMENT_ID`, `OPENBOX_AGENT_PROOF_AUDIENCE`. DID and Okta identity
  fields are mutually exclusive; the canonical Okta private-key encoding is PKCS8 PEM.
- `EvaluationClient.emit_handoff` / `aemit_handoff` — source-authenticated handoff
  (`POST /api/v1/handoffs` for openbox_did, `/api/v2/handoffs` for okta_ai_agent).
  Inferred unsigned mode raises `OpenBoxConfigError` (no source identity to prove)
  instead of silently falling back to the legacy receiver-authenticated event.
- `EvaluationClient.validate_okta_identity_transition` /
  `avalidate_okta_identity_transition` and `.validate_openbox_did_identity_transition` /
  `avalidate_openbox_did_identity_transition` — transition-preflight helpers that sign
  with an **explicit candidate identity** and never fall back to the client's active
  signer, even if the client happens to already use the same identity method.

### Fixed
- **BREAKING (security fix):** `EvaluationClient.evaluate` / `aevaluate` and
  `.poll_approval` / `.apoll_approval` now raise an actionable
  `OpenBoxAuthError`/`OpenBoxSigningError` on HTTP 401/403, regardless of
  `on_api_error`. Previously, evaluate routed every `>= 400` response — including
  401/403 — through the network-failure path, which under the default `fail_open`
  produced a fallback `ALLOW`; an agent whose key was revoked kept operating,
  ungoverned. Approval polling treated 401/403 the same as a transient poll failure
  (returned `None`, read by callers as "still pending"), so a revoked agent's
  approval wait never terminated. Both are now hard authentication failures: they
  fail closed unconditionally and are never retried against the other API version.
  A genuine network error or 5xx is unaffected and still respects `on_api_error`.

## [1.2.0] - 2026-07-23

### Changed
- **BREAKING:** Renamed the public BLOCK remediation contract from `retry_plan` to `patch`.
  `RetryPlan` is now `Patch`, `RetryDirective` is now `PatchDirective`, and
  `handle_retryable_block()` is now `handle_patch()`. `EvaluationResult.retry_plan` and
  `ApprovalResult.retry_plan` are now `.patch`. The parser now reads only the canonical outer
  wire key `patch`; the old `retry_plan` key is no longer recognized.
- The verdict gate is unchanged: a directive is still surfaced only for an exact `BLOCK` verdict
  carrying a valid patch — never for HALT/`should_stop()`, and never for an expired approval
  result.

### Notes
- This is a breaking release: the old public names (`RetryPlan`, `RetryDirective`,
  `handle_retryable_block`, `.retry_plan`) are removed, not aliased. Consumers still pinned to
  `1.1.0` remain fail-safe — they ignore the unknown `patch` field but still enforce the `BLOCK`
  verdict.

## [1.1.0] - 2026-07-21

### Added
- `RetryPlan` and `RetryDirective` dataclasses in `openbox_core.contracts.results`.
- Optional `retry_plan` directive parsing on both `EvaluationResult` and `ApprovalResult`.
  A `_MISSING` sentinel keeps a present `new_input: null` distinct from an absent field; falsy
  values (`null`, `""`, `0`, `[]`, `{}`) are preserved; a boolean `new_input` is rejected; and every
  number (recursively) must be finite and, if integral, a JS-safe integer (`|n| <= 2^53 - 1`).
- `handle_retryable_block(result)` — an opt-in, pure inspector that returns a `RetryDirective` only
  for a `BLOCK` verdict carrying a valid plan. Returns `None` for a plain BLOCK, every non-BLOCK
  verdict (including HALT), a pending verdict, and an expired `ApprovalResult`.

### Notes
- Default enforcement is unchanged: a `BLOCK` verdict still raises `GovernanceBlockedError`. The new
  helper is opt-in and never triggers an automatic retry; malformed or ineligible plans are treated
  as absent (never fail open).
