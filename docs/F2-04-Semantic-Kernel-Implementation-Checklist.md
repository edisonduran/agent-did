# F2-04 - Semantic Kernel Implementation Checklist

## Objective

Convert the Semantic Kernel package in `integrations/semantic-kernel/` from an SDK-ready scaffold into a functional Python-oriented integration without reopening already settled language-scope decisions.

Use this checklist when implementation work starts or when a PR changes the package shape, runtime hooks, tools, middleware or documentation.

---

## Current Baseline

- [x] The package declares itself as `functional` and that status matches the shipped integration surface.
- [x] `integrations/semantic-kernel/README.md` no longer describes the Python SDK as future work.
- [x] `docs/archive/F2-04-Semantic-Kernel-Integration-Design.md` still matches the intended runtime surface.
- [x] RC metadata stays aligned with the coordinated `1.0.0rc4` release train and the package now carries the frozen `agent-did-sdk==1.0.0rc4` dependency floor expected for the core RC.

---

## Factory And Public Surface

- [x] Keep `createAgentDidSemanticKernelIntegration(...)` as a conceptual alias while the Python-first surface ships as `create_agent_did_semantic_kernel_integration(...)`.
- [x] Define the Python adapter return shape before adding secondary helpers.
- [x] Keep the public concepts centered on Semantic Kernel-native surfaces: tools, middleware, context and observability hooks.

---

## Runtime Integration

- [x] Map Agent-DID tools to host-friendly tool specs suitable for framework tool registration.
- [x] Define middleware or runtime hooks for identity injection without exposing secrets.
- [x] Define how session or workflow context carries identity metadata safely.

---

## Security

- [x] Keep sensitive capabilities opt-in: HTTP signing, payload signing and key rotation.
- [x] Ensure private keys never enter model-visible prompts or runtime context.
- [x] Ensure error, logging and observability paths stay sanitized by default.

---

## Documentation And Examples

- [x] Add at least one runnable example covering the target Python runtime surface.
- [x] Document secure defaults and opt-in exposure flags in `integrations/semantic-kernel/README.md`.
- [x] Keep README, design doc and package metadata aligned in the same PR.

---

## Validation

- [x] Add tests for the adapter factory and tool exposure.
- [x] Add tests for middleware or context injection semantics.
- [x] Add tests for secure defaults and failure handling.
- [x] Add an optional real-runtime smoke path against `semantic-kernel` without forcing the runtime dependency in the default install.

## Full Parity Claim Closure

- [x] Add automated host-runtime coverage beyond the current smoke path, including at least one sessionful or multi-step flow.
- [x] Add automated coverage for a sequence that exercises more than one Agent-DID tool in the same runtime scenario.
- [x] Add a specialized observability surface or adapter beyond generic structured events, with redaction guarantees validated by tests.
- [x] Add at least two deeper operational recipes: one multi-step or multi-tool recipe and one environment-aware observability or deployment recipe.
- [x] Update README, parity matrix, maturity-gap assessment and review checklist together so the repository can accurately claim full parity with LangChain Python.

## Current Closure Notes

- The shipped package is Python-native and no longer depends on the legacy JS scaffold.
- The integration exposes tool specs, session context helpers and middleware-like hooks without forcing a hard runtime dependency.
- The package now exposes a `.[runtime]` extra and a semantic-kernel plugin helper for validating real host compatibility.
- The pytest bootstrap for async tests is now resilient to both clean environments and environments where `pytest-asyncio` is already auto-loaded.
- Test bootstrap helpers continue to follow repo style rules, including spaces-only indentation so the Python lint step stays green across CI images.
- Dedicated CI coverage is expected in `.github/workflows/ci-semantic-kernel.yml`.
- Observability is vendor-neutral and sanitized by default, and now also projects to OpenTelemetry through an optional specialized adapter.
- Runtime validation now includes a real semantic-kernel multi-step lifecycle with signing, verification, key rotation and document-history evidence.
- The package now ships three operational recipes covering base runtime validation, composed observability and a production-oriented host sequence.

---

## Exit Rule

F2-04 is implementation-ready for release review when the package has a functional adapter, runnable example, automated tests and documentation that matches shipped behavior.

---

## Changelog

| Date | Change |
|------|--------|
| 2026-12-19 | Metadata moved to the stable `1.0.0` release; pins `agent-did-sdk==1.0.0` and declares `Development Status :: 5 - Production/Stable`. No functional changes to the integration surface. |
| 2026-11-14 | `allow_private_network_targets=True` reaches the SDK signer (`http_security`). `SemanticKernelTool.invoke` / `ainvoke` and the kernel plugin handlers validate arguments through `args_schema` (`extra="forbid"`, URL and payload size limits) before calling the tool. |
| 2026-11-14 | HTTP target validation uses the SDK policy (`validate_http_target`) and `sanitization.py` re-exports the SDK sanitizer (`sanitize_observability_attributes`, `sanitize_headers`, `sanitize_url`, `redact_value`); `sanitize_callback_payload` uses the SDK's sensitive-name rule. Local copies deleted. |
| 2026-11-14 | The real-runtime smoke test enables `resolve_did` and `verify_signatures`, which are opt-in since rc.5. |
| 2026-11-12 | `resolve_did` and `verify_signatures` are opt-in (default `False`), like the signing tools: the model chose which DID to resolve and, with an HTTP resolver, triggered outbound requests. Tests, the production recipe example and README enable them explicitly. |
| 2026-11-12 | Tools sign with the first active `assertionMethod` key (`get_active_signing_key_id`), which verifiers require, instead of `authentication[0]`. |
| 2026-11-12 | Tools sign payloads and HTTP requests with the runtime identity's external `signer` (KMS, HSM) when it has one; `rotate_key` refuses such an agent. New test `test_external_signer.py`. |
| 2026-11-12 | `sign_http_request` raises `ValueError` when the runtime identity has no active authentication key, because the SDK now requires the verification method id (same behavior as the A2A client). Type-check fix; no other change to the integration surface. |
| 2026-11-12 | RC metadata moved to the `1.0.0rc5` release train (npm `1.0.0-rc.5`); pins the matching `agent-did-sdk`. No functional changes to the integration surface. |
| 2026-11-04 | Semantic Kernel README quickstart now imports `LocalKeySigner` (the snippet used it without importing it). Documentation only; no change to the integration surface. |
| 2026-11-04 | M-09: Semantic Kernel examples and tests create identities with an Ed25519 `LocalKeySigner` controller (`controllerSigner` / `controller_signer`) instead of an EVM wallet or address. No change to the integration surface; see `sdk/MIGRATION-1.0-rc.3-to-rc.4.md`. |
| 2026-11-04 | RC metadata moved to the `1.0.0rc4` release train (npm `1.0.0-rc.4`); pins the matching `agent-did-sdk`. No functional changes to the integration surface. |
| 2026-11-03 | Tools now resolve, verify and rotate through `agentIdentity.client` (`AgentDidClient`) instead of the deprecated static `AgentIdentity` API. Identities without an explicit client use the default client, so behavior and the public tool surface are unchanged. |
| 2026-11-03 | RC metadata moved to the `1.0.0rc3` release train; the package now pins `agent-did-sdk==1.0.0rc3`. The integration test suite passes unchanged against the rc.3 SDK (did:webvh v1.0 logs, RFC 9421 signatures, salted commitments). No functional changes to the integration surface. |
| 2026-11-02 | RC metadata moved to the `1.0.0rc2` security release train ([GHSA-g97p-4qrw-9hvf](https://github.com/edisonduran/agent-did/security/advisories/GHSA-g97p-4qrw-9hvf)); the package now pins `agent-did-sdk==1.0.0rc2`. No functional changes to the integration surface. |
| 2026-05-08 | RC metadata refreshed for the coordinated `1.0.0rc1` release train and the checklist now records the frozen `agent-did-sdk==1.0.0rc1` dependency expectation. |
| 2026-03-31 | Repository slug updated to `agent-did` and Semantic Kernel package metadata aligned to the new GitHub URL and `Agent-DID contributors` branding. No runtime, tool, middleware or API surface changes. |
| 2026-03-22 | Repository license migrated from MIT to Apache-2.0. `pyproject.toml` updated accordingly. No functional changes to the integration surface. |