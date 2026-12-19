# F2-05 - CrewAI Implementation Checklist

## Objective

Keep the CrewAI package in `integrations/crewai/` functionally complete and aligned with the repo narrative without re-opening already closed architectural questions.

Use this checklist when implementation work starts or when a PR changes CrewAI package shape, security defaults, callbacks or documentation.

---

## Current Baseline

- [x] The package declares itself as `functional` and that status matches the shipped runtime coverage.
- [x] `integrations/crewai/README.md` no longer describes the Python SDK as future work.
- [x] `docs/archive/F2-05-CrewAI-Integration-Design.md` still matches the intended CrewAI surface.
- [x] `docs/archive/F2-05-CrewAI-Maturity-Gap-Assessment.md` remains the reference document for the remaining maturity delta versus LangChain.
- [x] RC metadata stays aligned with the coordinated `1.0.0rc4` release train and the package continues to declare `agent-did-sdk==1.0.0rc4` as its core dependency floor for the frozen release candidate.

---

## Factory And Public Surface

- [x] Implement `create_agent_did_crewai_integration(...)` in `integrations/crewai/src/agent_did_crewai/__init__.py`.
- [x] Define the returned integration object shape before adding secondary helpers.
- [x] Keep the public surface Python-first and aligned with CrewAI concepts: tools, callbacks, guardrails and structured outputs.

---

## Tools

- [x] Add tools for current DID exposure, DID resolution and signature verification.
- [x] Keep sensitive operations opt-in: HTTP signing, payload signing and key rotation.
- [x] Ensure tool inputs and outputs are structured enough for `Task` and `Crew` composition.
- [x] Adapt shipped Agent-DID tools to CrewAI runtime-native `BaseTool` instances when the optional CrewAI runtime is installed, while preserving lightweight local wrappers when it is not.

---

## Callbacks And Guardrails

- [x] Add step/task callback hooks for Agent-DID traceability.
- [x] Expose structured observability primitives for callback fan-out and sanitized JSON logging.
- [x] Define optional guardrails for outputs that must carry DID-derived guarantees.
- [x] Ensure callback and guardrail paths do not leak private keys, raw payloads or raw signatures by default.
- [x] Keep shipped guardrail call signatures compatible with CrewAI runtime validation by preserving the `(bool, Any)` result contract while avoiding runtime-visible nested return annotations that break real `Task` construction.
- [x] Cover Python 3.12 guardrail compatibility with a regression that asserts the generated callable clears its runtime return annotation while still satisfying the typed factory contract used by strict `mypy`.

---

## Documentation And Examples

- [x] Add at least one runnable example covering the integration bundle.
- [x] Add a dedicated observability example for structured callback and logging flows.
- [x] Add a production-style recipe with environment guards, structured outputs, guardrail wiring and secure HTTP signing.
- [x] Document secure defaults and opt-in exposure flags in `integrations/crewai/README.md`.
- [x] Keep the design doc, README and package metadata aligned in the same PR.

---

## Validation

- [x] Add Python tests for the integration factory and exposed tools.
- [x] Add tests for secure defaults and failure handling.
- [x] Add package build validation once implementation exists.
- [x] Keep strict `mypy` compatibility for the shipped package surface, including helper properties and setters exercised by the CI matrix on Python 3.12.
- [x] Keep at least one CI smoke path that installs the optional CrewAI runtime and instantiates real `Agent`, `Task` and `Crew` objects with the published helper bundle.
- [x] Ensure the real-runtime smoke path passes runtime-compatible tools into CrewAI `Agent` and `Task` construction instead of only package-local wrappers.
- [x] Split the suite into clearer domains such as wiring, tool operations, security, observability and runtime smoke validation.

---

## Exit Rule

F2-05 is complete for repo scope when the package has a functional factory, explicit `Agent`/`Task`/`Crew` helpers, runnable wiring example, automated tests, successful build validation and documentation that matches shipped behavior.

---

## Changelog

| Date | Change |
|------|--------|
| 2026-12-19 | `1.0.0` published on PyPI: the README compatibility target names `agent-did-sdk ==1.0.0`. No code change. |
| 2026-12-19 | Metadata moved to the stable `1.0.0` release; pins `agent-did-sdk==1.0.0`. No functional changes to the integration surface. |
| 2026-11-14 | `allow_private_network_targets=True` reaches the SDK signer (`http_security`); before, the tool accepted the target and the SDK refused it. Test signs for `http://127.0.0.1:8080` end to end. |
| 2026-11-14 | The output guardrail reads the agent's output from CrewAI's `TaskOutput` (`pydantic`, `json_dict`, or `raw` parsed as a JSON object) and returns `(True, output)` (it returned `(True, None)`, which CrewAI rejects, and looked at the `TaskOutput` fields). Callbacks give the observer the plain structure, never the framework object; a failing event handler logs a warning instead of dropping the event silently. New `tests/test_runtime_kickoff.py` runs real tasks through `Crew.kickoff` with a fake LLM. |
| 2026-11-14 | HTTP target validation uses the SDK policy (`validate_http_target`) and observability uses the SDK sanitizer (`sanitize_observability_attributes`): sensitive fields are redacted whatever their type, headers with the same `{redacted, length}` marker. The output sanitizer uses the SDK's sensitive-name rule. Local copies deleted. |
| 2026-11-12 | `resolve_did` and `verify_signatures` are opt-in (default `False`), like the signing tools: the model chose which DID to resolve and, with an HTTP resolver, triggered outbound requests. Tests and README enable them explicitly and recommend `allowed_hosts` on the resolver. |
| 2026-11-12 | Tools sign with the first active `assertionMethod` key (`get_active_signing_key_id`), which verifiers require, instead of `authentication[0]`. |
| 2026-11-12 | Tools sign payloads and HTTP requests with the runtime identity's external `signer` (KMS, HSM) when it has one; `rotate_key` refuses such an agent. New test `test_external_signer.py`. |
| 2026-11-12 | `sign_http_request` raises `ValueError` when the runtime identity has no active authentication key, because the SDK now requires the verification method id (same behavior as the A2A client). Type-check fix; no other change to the integration surface. |
| 2026-11-12 | RC metadata moved to the `1.0.0rc5` release train (npm `1.0.0-rc.5`); pins the matching `agent-did-sdk`. No functional changes to the integration surface. |
| 2026-11-04 | M-09: CrewAI examples and tests create identities with an Ed25519 `LocalKeySigner` controller (`controllerSigner` / `controller_signer`) instead of an EVM wallet or address. No change to the integration surface; see `sdk/MIGRATION-1.0-rc.3-to-rc.4.md`. |
| 2026-11-04 | RC metadata moved to the `1.0.0rc4` release train (npm `1.0.0-rc.4`); pins the matching `agent-did-sdk`. No functional changes to the integration surface. |
| 2026-11-03 | Tools now resolve, verify and rotate through `agentIdentity.client` (`AgentDidClient`) instead of the deprecated static `AgentIdentity` API. Identities without an explicit client use the default client, so behavior and the public tool surface are unchanged. |
| 2026-11-03 | RC metadata moved to the `1.0.0rc3` release train; the package now pins `agent-did-sdk==1.0.0rc3`. The integration test suite passes unchanged against the rc.3 SDK (did:webvh v1.0 logs, RFC 9421 signatures, salted commitments). No functional changes to the integration surface. |
| 2026-11-02 | RC metadata moved to the `1.0.0rc2` security release train ([GHSA-g97p-4qrw-9hvf](https://github.com/edisonduran/agent-did/security/advisories/GHSA-g97p-4qrw-9hvf)); the package now pins `agent-did-sdk==1.0.0rc2`. No functional changes to the integration surface. |
| 2026-05-08 | RC metadata refreshed for the coordinated `1.0.0rc1` release train and the checklist now records the frozen `agent-did-sdk==1.0.0rc1` dependency expectation. |
| 2026-03-22 | Repository license migrated from MIT to Apache-2.0. `pyproject.toml` updated accordingly. No functional changes to the integration surface. |