# F2-04 - Semantic Kernel Integration Review Checklist

## Objective

Turn Semantic Kernel integration review into a repeatable artifact so scaffold updates and future implementation work cannot drift from the repository narrative.

Run this checklist whenever a change affects `integrations/semantic-kernel/**` or the F2-04 design and implementation documents.

---

## When To Run It

Run this checklist when a change affects one or more of the following:

- `integrations/semantic-kernel/**`
- `docs/archive/F2-04-Semantic-Kernel-Integration-Design.md`
- `docs/F2-04-Semantic-Kernel-Implementation-Checklist.md`
- Semantic Kernel tools, middleware, context, README or package metadata

---

## Scaffold Governance

- [ ] The package status is still correct for the shipped state (`functional` for the current Python integration surface).
- [ ] README, design doc and package metadata describe the same current state.
- [ ] No Semantic Kernel document refers to the Python SDK as future work.
- [ ] If release metadata changes, the README and package metadata still agree on the coordinated `1.0.0rc4` dependency on `agent-did-sdk`.

---

## Public Surface

- [ ] The intended factory name remains `createAgentDidSemanticKernelIntegration(...)` at the conceptual surface.
- [ ] Public concepts remain centered on runtime-native surfaces: tools, middleware, context and observability.
- [ ] Any newly introduced helper surface is documented in the README and reflected in the implementation checklist.
- [ ] Any runtime helper added for host validation, such as `create_semantic_kernel_plugin(...)`, remains optional and documented as a host-compatibility surface rather than a forced default dependency.

---

## Security

- [ ] Sensitive capabilities remain opt-in.
- [ ] Private keys remain outside model-visible prompts and context.
- [ ] Runtime hooks, logging and future observability paths do not expose raw secrets by default.
- [ ] Runtime smoke tests and operational recipes redact payloads, signatures and sensitive headers in emitted observability events.

---

## Documentation And Delivery

- [ ] `docs/F2-04-Semantic-Kernel-Implementation-Checklist.md` still reflects the next concrete delivery step.
- [ ] The README still points to the implementation and review checklists.
- [ ] If shipped behavior changes, the design doc is updated in the same PR.
- [ ] If runtime compatibility scope changes, the parity matrix and maturity-gap assessment are updated in the same PR.
- [ ] If an operational recipe is added, the README explains when to run it and what it validates.

---

## Runtime Validation

- [ ] The optional `.[runtime]` extra still installs the intended host-validation dependency without bloating the default package install.
- [ ] The semantic-kernel smoke path validates at least one zero-argument tool and one parameterized tool.
- [ ] The test suite still guarantees async pytest support in a clean environment without double-registering `pytest_asyncio` when the plugin is auto-loaded by the host environment.
- [ ] Test bootstrap helpers under `tests/` still follow the repository Python style rules, including spaces-only indentation required by Ruff.

## Full Parity Claim Gate

- [x] Automated host coverage now goes beyond plugin registration and single tool invocation.
- [x] A specialized observability path now exists and its redaction guarantees are tested.
- [x] The integration now ships deeper operational recipes than the original base runtime recipe.
- [x] The parity claim is upgraded in README, parity matrix, maturity-gap assessment and implementation/review artifacts in the same PR with no residual caveat that contradicts the new claim.

---

## Decision Rule

Semantic Kernel review is complete when the scaffold state is accurately described, runtime validation claims are backed by executable checks, security expectations remain explicit, and all implementation-facing artifacts agree on the delivered scope and next step.

---

## Changelog

| Date | Change |
|------|--------|
| 2026-12-19 | Release metadata moved to the stable `1.0.0` release; pins `agent-did-sdk==1.0.0` and declares `Development Status :: 5 - Production/Stable`. No functional changes to the integration surface. |
| 2026-11-14 | Review gate: every tool entry point (direct `invoke`/`ainvoke` and kernel plugin) validates arguments with the tool's schema; private-target option tested end to end. |
| 2026-11-14 | Review gate: no local copy of target validation or observability sanitization; both come from the SDK. |
| 2026-11-14 | Review gate: runtime tests enable every opt-in tool they call. |
| 2026-11-12 | Review gate: the default exposure is `current_identity` only; `resolve_did` and `verify_signatures` are opt-in. |
| 2026-11-12 | Review gate: signing tools use an `assertionMethod` key. |
| 2026-11-12 | Review gate: an agent created with an external signer signs through the tools; tool rotation refuses it. |
| 2026-11-12 | `sign_http_request` raises `ValueError` when the runtime identity has no active authentication key, because the SDK now requires the verification method id (same behavior as the A2A client). Type-check fix; no other change to the integration surface. |
| 2026-11-12 | RC metadata moved to the `1.0.0rc5` release train (npm `1.0.0-rc.5`); pins the matching `agent-did-sdk`. No functional changes to the integration surface. |
| 2026-11-04 | Semantic Kernel README quickstart now imports `LocalKeySigner` (the snippet used it without importing it). Documentation only; no change to the integration surface. |
| 2026-11-04 | M-09: Semantic Kernel examples and tests create identities with an Ed25519 `LocalKeySigner` controller (`controllerSigner` / `controller_signer`) instead of an EVM wallet or address. No change to the integration surface; see `sdk/MIGRATION-1.0-rc.3-to-rc.4.md`. |
| 2026-11-04 | RC metadata moved to the `1.0.0rc4` release train (npm `1.0.0-rc.4`); pins the matching `agent-did-sdk`. No functional changes to the integration surface. |
| 2026-11-03 | Tools now resolve, verify and rotate through `agentIdentity.client` (`AgentDidClient`) instead of the deprecated static `AgentIdentity` API. Identities without an explicit client use the default client, so behavior and the public tool surface are unchanged. |
| 2026-11-03 | RC metadata moved to the `1.0.0rc3` release train; the package now pins `agent-did-sdk==1.0.0rc3`. The integration test suite passes unchanged against the rc.3 SDK (did:webvh v1.0 logs, RFC 9421 signatures, salted commitments). No functional changes to the integration surface. |
| 2026-11-02 | RC metadata moved to the `1.0.0rc2` security release train ([GHSA-g97p-4qrw-9hvf](https://github.com/edisonduran/agent-did/security/advisories/GHSA-g97p-4qrw-9hvf)); the package now pins `agent-did-sdk==1.0.0rc2`. No functional changes to the integration surface. |
| 2026-05-08 | Added an explicit review gate for RC metadata alignment so README/package metadata stay synchronized during the `1.0.0rc1` freeze. |
| 2026-03-31 | Repository slug updated to `agent-did` and Semantic Kernel package metadata refreshed to the new GitHub URL and project branding. Review artifacts updated to record that the change is packaging/governance-only, with no functional integration drift. |
| 2026-03-22 | Repository license migrated from MIT to Apache-2.0. `pyproject.toml` updated accordingly. No functional changes to the integration surface. |