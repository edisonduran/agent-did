# Release 1.0.0 Criteria — Agent-DID

**Status:** Draft
**Audience:** Contributors, Reviewers, Maintainers
**Last updated:** 2026-11-16
**Owner:** Maintainers (`edison.munoz` + team)
**Governed by:** [Documentation-Governance.md](Documentation-Governance.md)

---

## 1. Scope of 1.0.0

This document defines the exit criteria for reaching version **1.0.0 of the Agent-DID core ecosystem after ADR-001**: the RFC, SDKs, and framework integrations that implement Agent-DID as an application pattern on top of `did:webvh`.

The old path assumed `did:agent` might need to become a new DID method. That is no longer the 1.0 gate. Standards collaboration with DIF/W3C remains valuable, but it is a post-1.0 or parallel adoption track, not approval required for a stable release.

**A user installing `agent-did 1.0` must obtain a coherent, mutually compatible web-native set:**

| Package | Pre-1.0 release | Published | Last RC | Registry |
|---|---|---|---|---|
| `@agentdid/sdk` (TypeScript) | 0.2.0 | 1.0.0 (`latest`) | 1.0.0-rc.5 | npm |
| `agent-did-sdk` (Python) | 0.1.0 | 1.0.0 | 1.0.0rc5 | PyPI |
| `@agentdid/langchain` (LangChain JS) | 0.1.0 | 1.0.0 (`latest`) | 1.0.0-rc.5 | npm |
| `agent-did-langchain` (LangChain Python) | — | 1.0.0 | 1.0.0rc5 | PyPI |
| `agent-did-crewai` | — | 1.0.0 | 1.0.0rc5 | PyPI |
| `agent-did-semantic-kernel` | — | 1.0.0 | 1.0.0rc5 | PyPI |
| `agent-did-microsoft-agent-framework` | — | 1.0.0 | 1.0.0rc5 | PyPI |
| `agent-did-a2a` | — | 1.0.0 | 1.0.0rc5 | PyPI |
| `agent-did-mcp` | — | 1.0.0 | 1.0.0rc5 (new in rc.5) | PyPI |

`@agentdid/evm` (`1.0.0-rc.4`) was also published from this repository, as an optional package outside the core `1.0.0` set. From `1.0.0-rc.5` it is released from [edisonduran/agent-did-evm](https://github.com/edisonduran/agent-did-evm) together with the Python adapter `agent-did-evm` (see section 2.4).

The Solidity contracts and EVM deployment material are **out of scope for core `1.0.0`**. They live in the separate repository `edisonduran/agent-did-evm`, and there is no EVM package, testnet, deployed-address, or ABI gate for the core web-native release. If a concrete need appears later, the maintainers will reopen the topic as a separate scope decision after `1.0.0`.

**RFC-001** must simultaneously transition from `Public Review v1` (Draft) to `Stable`.

## 1.1 Roadmap Alignment

This release plan is intended to be **consistent with the public roadmap in [README.md](../README.md)** and should be read as a **stabilization and release-maturation milestone**, not as completion of every open roadmap track.

The current post-ADR-001 intent is:

- **Covered by the 1.0 plan**: stabilization and co-versioned release of the already delivered tracks F1-01, F1-02, F1-03, F1-05, F1-06, F2-01, F2-02, F2-04, F2-05, and F2-09.
- **Pulled into core 1.0 by release criteria**: only work required to make the shipped `did:webvh` default reliable, documented, versioned, and installable across SDKs/integrations.
- **EVM explicitly excluded from core 1.0**: F2-06 public testnet deployment, contract deployment metadata, and EVM package/profile release work are deferred. They do not ship in the core `1.0.0` tag.
- **Explicitly out of scope for core 1.0 unless maintainers change scope**: F1-04 as a formal DIF submission, F2-03 production-resolver hardening beyond the shipped universal-resolver/source-adapter baseline, F2-07 formal whitepaper publication, F2-08 Azure AI Agent Service integration, and the full Phase 3 standardization/maturity track.
- **Already available and therefore not a blocker for 1.0**: the universal resolver baseline itself is shipped in both SDKs, including cache, registry lookup, HTTP/IPFS gateway fetching, JSON-RPC support, direct `did:wba` web resolution, and failover-oriented tests/smokes.

## 1.2 Release Path After ADR-001

The path to `1.0.0` is now:

1. **Freeze the core contract**: RFC-001 Stable, public SDK APIs frozen, DID document shape stable, A2A composition semantics stable.
2. **Harden the release surface**: CI gates, coverage targets, API snapshots, migration guides, compatibility matrix, clean install smokes.
3. **Optionally publish a beta**: use `1.0.0-beta.N` only if the implementation is complete enough for external validation but the maintainers still expect narrow pre-freeze changes before declaring the release contract stable.
4. **Publish a release candidate**: SDKs + integrations under `1.0.0-rc.N`, once the intended `1.0` contract is frozen and remaining work is limited to validation, release operations, or stable-only publication gates. Because the project is still pre-adoption, this is a validation window, not a broad marketing launch.
5. **Tag core `v1.0.0`**: only after the stable gates pass.
6. **Defer non-core tracks**: Azure integration, whitepaper, standards working-note outreach, certification service, and any future EVM/on-chain profile evaluation stay outside the core `1.0.0` release path.

## 1.3 Pre-Release Label Policy

The project uses the standard SemVer pre-release ladder:

- **`1.0.0-beta.N`** — implementation-complete enough for outside testing, but the maintainers still reserve the right to make narrow pre-`1.0` contract changes. Beta should be used sparingly and only when the team still expects something more than bugfix, packaging, or documentation adjustments.
- **`1.0.0-rc.N`** — the maintainers believe the release could become `1.0.0` without further breaking changes. At RC stage, the public contract is treated as frozen; only bugfixes, packaging fixes, documentation corrections, CI hardening, and release-ops fixes should remain.
- **`1.0.0`** — stable. Every release criterion in section 2 must be satisfied.

Promotion rules for this release train:

- **Beta -> RC** requires that planned breaking changes are exhausted, the public SDK surface is frozen, migration guidance exists for both SDKs, and the remaining open items are no longer contract-shaping.
- **RC -> Stable** requires that every non-negotiable criterion in section 2 is closed, including any time-window evidence such as `C-QA-8` and any stable-only documentation/status changes.
- **Do not use `alpha` after `beta`**. If the team needs to step back from an RC or beta because the contract is no longer believed to be near-stable, cut a later beta or stay on `0.x`; do not relabel the train as `alpha`.

Current recommendation for the normalized `v1.0.0` branch state:

- The first prerelease was **`1.0.0-rc.1`** (the last one was `1.0.0-rc.5`, before `1.0.0`), not `1.0.0-beta.1`, because Sprint 1 hardening, migration guides, integration evidence, and API-freeze work are already in place.
- A beta should only be introduced if maintainers deliberately reopen contract-shaping work before the first prerelease is cut.

---

## 2. Exit Criteria (Non-Negotiable)

### 2.1 Specification

- [x] **C-SPEC-1** — RFC-001 marked as `Stable` in [docs/INDEX.md](INDEX.md) and on its own header.
- [x] **C-SPEC-2** — `RFC-001-Compliance-Checklist.md` reports MUST `11/11 PASS` and SHOULD `5/5 PASS` (self-assessment; external evidence is the [External Conformance Matrix](External-Conformance-Matrix.md)).
- [x] **C-SPEC-3** — Security section of the RFC reviewed and signed off by ≥1 reviewer external to the lead maintainer. _Evidence: Tetsurohhori reviewed RFC-001 §8 at `76015096` in [#310](https://github.com/edisonduran/agent-did/issues/310#issuecomment-7096220103) and signed off on condition that two requirements stated only in the informative §8.1 move into normative sections. [#311](https://github.com/edisonduran/agent-did/pull/311) (`70d12439`) did that and applied the other recommendations; the reviewer confirmed the sign-off as unconditional at `70d12439` on 2026-11-23 ([comment](https://github.com/edisonduran/agent-did/issues/310#issuecomment-7116920249))._
- [x] **C-SPEC-4** — Public errata procedure documented in the RFC (how corrections are proposed and accepted post-1.0 without a major bump). _Evidence: RFC-001 §11.2._

### 2.2 SDKs and Public API

- [x] **C-API-1** — Public **export-name** baseline frozen and enforced per SDK (first stage of the API gate):
  - TypeScript: versioned export-name snapshot artifact checked into the repo (`sdk/public-api.snapshot.txt`), generated from `sdk/src/index.ts` named exports.
  - Python: explicit `__all__` in public modules + versioned export-name snapshot artifact checked into the repo (`sdk-python/public-api.snapshot.txt`), generated from `__all__` literals.
  - Snapshot drift is a blocking CI failure in `ci.yml` (TS) and `ci-python.yml` (Python).
  - Scope limitation: this stage detects **added/removed/renamed** public exports only. It does **not** detect signature, type, or class-member changes — those are covered by C-API-2.
- [x] **C-API-2** — Signature-level public API compatibility gate (follow-up to C-API-1):
  - TypeScript: emit `.d.ts` and diff the generated signature snapshot on every PR (`sdk/public-api.signature.snapshot.txt`, checked via `npm --prefix sdk run api:signature:check`).
  - Python: capture signatures and class members and diff the generated signature snapshot on every PR (`sdk-python/public-api.signature.snapshot.txt`, checked via `python sdk-python/scripts/public_api_signature_snapshot.py --check`).
  - Any change to this signature-level snapshot requires a major bump (post-1.0).
  - Tracking issue: see `RELEASE-1.0-CRITERIA` follow-up issue *Harden public API snapshot to signature-level gate*.
- [x] **C-API-3** — `@internal` / private symbols clearly marked; not part of the public contract. _Evidence: [DEPRECATION-POLICY.md](DEPRECATION-POLICY.md) "Public API Contract" defines public and internal for both SDKs. TypeScript: only the entry point is reachable (`exports` map, checked by `sdk/tests/PublicSurface.test.ts`), internal class members are `private`, and `@internal` is reserved for an exported symbol outside the contract (none in `1.0.0`). Python: `__all__` of `agent_did_sdk`; submodules and `_` names are internal. Integrations and examples import only the entry points (`scripts/check-public-api-imports.js`, `ci-public-api-imports.yml`)._
- [x] **C-API-4** — `MIGRATION-0.x-to-1.0.md` per SDK (TS and Python) with executable `before/after` examples.

### 2.3 Conformance and Interoperability

- [x] **C-INTEROP-1** — `conformance:rfc001` suite running as a **blocking gate** in CI (not informational).
- [x] **C-INTEROP-2** — Shared fixtures in `fixtures/` consumed by **both** SDKs in every PR. _Evidence: `ci-cross-sdk-interop.yml`; `ci.yml` and `ci-python.yml` trigger on `fixtures/**`._
- [x] **C-INTEROP-3** — Equivalent DID documents produce the same `documentRef` (canonical hash) in TS and Python. _Evidence: `sdk/tests/crypto.test.ts`, `sdk-python/tests/test_interop_vectors.py` against the shared `expectedDocumentRef`._
- [x] **C-INTEROP-4** — Compatibility matrix published (package × package, version × version) in `docs/`, currently tracked in [RELEASE-1.0-COMPATIBILITY-MATRIX.md](RELEASE-1.0-COMPATIBILITY-MATRIX.md).

### 2.4 Deferred EVM / On-Chain Profile

Core `1.0.0` excludes any EVM/on-chain profile. The Solidity contracts and both EVM adapters moved to [edisonduran/agent-did-evm](https://github.com/edisonduran/agent-did-evm) in `1.0.0-rc.5` ([ADR-004](ADR-004-EVM-Profile-Satellite.md)). There are no ABI-freeze, public testnet, deployed-address, audit-triage, or contract-upgrade gates for the core release.

If future user demand creates a concrete EVM/on-chain need, the project will evaluate it after `1.0.0` as a separate profile with its own scope, versioning, security review, and release gates.

### 2.5 Coverage and Quality

- [x] **C-QA-1** — Coverage ≥**85%** lines in `sdk/` and `sdk-python/`. _Evidence: `sdk/jest.config.js` global threshold; `--cov-fail-under=85` in `ci-python.yml`._
- [x] **C-QA-2** — Coverage **100%** in critical modules: `crypto`, `signing`, `verification`, `resolver`. _Evidence: 100% of lines, per module, in both SDKs: TypeScript `sdk/src/{crypto,verification,resolver,http-signatures}/` and `sdk/src/core/{http-signatures,message-signing}.ts` (`coverageThreshold` in `sdk/jest.config.js`, enforced by `npm --prefix sdk test -- --coverage` in `ci.yml`); Python the matching `agent_did_sdk` modules (`sdk-python/scripts/check_critical_coverage.py` in `ci-python.yml`, every Python version). A defensive branch that no input reaches carries `istanbul ignore` or `pragma: no cover` with the reason in the code. Branch coverage is reported, not gated._
- [x] **C-QA-3** — Each shipped integration (LangChain JS/Py, CrewAI, SK, MS AF, A2A) has a complete row in [RELEASE-1.0-INTEGRATION-EVIDENCE.md](RELEASE-1.0-INTEGRATION-EVIDENCE.md): dedicated CI workflow green, scenario tests over the public adapter contract, and runtime smoke where host behavior matters. Line coverage is reported but not gated. _Reworded 2026-11-01 from a per-integration ≥75% line-coverage gate, superseded by the Sprint 1 evidence model._
- [x] **C-QA-4** — E2E tests for **anti-replay** (clock skew ±60s, nonce reuse, expired signature).
- [x] **C-QA-5** — E2E tests for **key rotation** (≥3 cycles) + working verification of rotated-out keys at a stated time (`verifySignatureAtTime`, RFC-001 §6.2.2; the earlier `verifyHistoricalSignature` was removed in `1.0.0-rc.5`).
- [x] **C-QA-6** — E2E tests for **revocation** in the canonical `did:webvh` path and explicit compatibility paths included in the release.
- [x] **C-QA-7** — **SSRF** tests covering loopback, link-local, AWS/GCP/Azure metadata, IPv6 mapped.
- [x] **C-QA-8** — All 10 core release-critical GitHub Actions validation workflows green for **≥30 consecutive days** prior to tagging stable `v1.0.0`. _Evidence: the window ran from `2026-11-14T19:59:25Z` (`ad35137b`, the first green run after the last failure, `CI - Semantic Kernel Integration` at `2026-11-14T19:42:43Z` on `b2982da5`) and reached 30 days on `2026-12-14T19:59:25Z`. An audit of `main` on 2026-12-14, after the merge of #332 (`20efb627`), found no failed run of any of the 10 workflows since the window opened: 632 runs, 608 successful and 24 cancelled by a newer push on `main` (workflow `concurrency`), which are not failures. Each workflow ran on all 30 days of its daily schedule (`cron: '17 6 * * *'`, 300 scheduled runs in all), so the window is backed by actual runs. The 10 workflows are `ci`, `ci-python`, `ci-langchain-js`, `ci-langchain-python`, `ci-langchain-didwba-smoke`, `ci-crewai`, `ci-semantic-kernel`, `ci-microsoft-agent-framework`, `ci-a2a` and `ci-cross-sdk-interop`. The window must still hold at the tag: a failed run of one of them on `main` before `v1.0.0` reopens this criterion._
- [x] **C-QA-9** — Clean-machine smoke install from npm/PyPI validated for the core RC packages. _Evidence: `registry-install-smoke.yml` run `41388055764` (2026-11-02, PR #109) green on ephemeral runners without a repository checkout: npm on Ubuntu/Windows × Node 22/24 runs the QUICKSTART flow; each of the 6 PyPI packages on Python 3.10/3.12 imports and resolves `agent-did-sdk==1.0.0rc1`. The same result was reproduced locally on 2026-11-01. Re-run via `workflow_dispatch` for each new RC or stable cut. Since 2026-12-05 ([PR #323](https://github.com/edisonduran/agent-did/pull/323)) the workflow runs the `QUICKSTART.md` code blocks as written, with the versions the document installs, on every platform `sdk-python/README.md` lists as supported, and also runs weekly and on changes to `QUICKSTART.md`. Run `47582196969` is green against `@agentdid/sdk@next` (`1.0.0-rc.5`) and `agent-did-sdk==1.0.0rc5`: npm on Ubuntu x64/arm64, macOS 15 and Windows 2025 × Node 22/24, and the Python example on the same four platforms × Python 3.10/3.12/3.14 plus 3.11/3.13 on Ubuntu._
- [x] **C-QA-10** — Adversarial review (BMad core task `adversarial-review`) completed over crypto and signing code.

### 2.6 Operations and Resolver

- [x] **C-OPS-1** — Resolver HA drill scheduled in GitHub Actions (`schedule:` weekly), green for ≥4 documented runs. _Evidence: 14 green runs of `resolver-ha-drill.yml` (2026-05-11 → 2026-07-20); after a pause the weekly schedule resumed on 2026-11-02 and is green on 2026-11-02, 2026-11-09 and 2026-11-16._
- [x] **C-OPS-2** — `RFC-001-Resolver-HA-Runbook.md` validated by a recent dry run. _Evidence: dry run on 2026-11-17 against `1.0.0-rc.5` (`be7feee7`), following the runbook's procedure 4.4 in both SDKs (simulated drill, baseline, primary failure against the public target, negative control, restore); the results are recorded in section 7 of the runbook._

### 2.7 Supply Chain

- [x] **C-SUPPLY-1** — SBOM (CycloneDX) generated and published per package. _`publish-release-train.yml` calls `ci-sbom.yml` on release tags, which attaches one CycloneDX 1.6 SBOM per package (2 npm + 7 Python) to the GitHub Release ([#293](https://github.com/edisonduran/agent-did/pull/293)). Verified on 2026-11-17 by backfilling the [`v1.0.0-rc.5` release](https://github.com/edisonduran/agent-did/releases/tag/v1.0.0-rc.5) from the tagged commit ([run 43989856776](https://github.com/edisonduran/agent-did/actions/runs/43989856776)); each SBOM names its package at `1.0.0-rc.5` / `1.0.0rc5`._
- [x] **C-SUPPLY-2** — SLSA L2 provenance via OIDC for npm/PyPI publication.
- [x] **C-SUPPLY-3** — npm/PyPI publication uses short-lived tokens (no static PATs).

### 2.8 Documentation

- [x] **C-DOC-1** — Root `CHANGELOG.md` with per-package section and `1.0.0` entry. _Evidence: the `[1.0.0]` entry opens with a **Packages** section, as every entry since `1.0.0-rc.1`, which [SDK-Release-Checklist.md](SDK-Release-Checklist.md) requires for each release. The root changelog is the only one (no package ships its own); it lists the packages._
- [x] **C-DOC-2** — `MIGRATION-0.x-to-1.0.md` per SDK.
- [x] **C-DOC-3** — `DEPRECATION-POLICY.md` updated with strict SemVer post-1.0.
- [x] **C-DOC-4** — Quickstart validated by ≥1 external contributor on a clean machine. _Evidence: darklordVirtual ran both Quickstart examples on 2026-12-05 on Debian GNU/Linux 13 (x86-64), in a fresh Python virtual environment and an empty npm directory, with the SDKs installed from the public registries (`agent-did-sdk==1.0.0rc5` on Python 3.12.16, `@agentdid/sdk@1.0.0-rc.5` on Node.js 24.22.3). Both returned `ok: true` without code changes ([#319](https://github.com/edisonduran/agent-did/issues/319#issuecomment-7443868963)). The only issue was proxy settings in the reporter's own shell, not the Quickstart._
- [x] **C-DOC-5** — `docs/INDEX.md` with a **"Releases"** section pointing to CHANGELOG and compatibility matrix.
- [x] **C-DOC-6** — README no longer carries the *"Public Review v1"* phrasing (replaced with *"Stable 1.0"*) — only at the moment of the final tag. _Evidence: the README badge reads "Stable 1.0" (`status-1.0.0`) and no live README or `SECURITY.md` calls the project Public Review; ticked in the release PR merged right before the `v1.0.0` tag._

### 2.9 Demo and Anchor Adopter

- [x] **C-DEMO-1** — `agent-did-in-action` serving the `1.0.0-rc.N` build during the feedback period. _Evidence: the demo runs on `@agentdid/sdk@1.0.0-rc.5` since 2026-11-16 (agent-did-in-action PR #1, `6668b326`, deployed to GitHub Pages), before the rc.5 feedback window opens._
- [x] **C-DEMO-2** — Visual smoke without regressions on the public demo with the RC. _Evidence: the demo's Playwright smoke (5/5: gallery, every demo, tamper detection, attacker mode) passed against the rc.5 production build in the PR #1 CI run on Node 22._
- [ ] **C-DEMO-3** — *(Recommended, non-blocking)* At least one external *anchor adopter* willing to publicly state production use of 1.0.

### 2.10 Release Engineering

- [x] **C-REL-1** — All core packages bumped simultaneously under a single monorepo tag for each prerelease stage used (`1.0.0-beta.N`, if any, and `1.0.0-rc.N`). The first RC cut for the stable path is `1.0.0-rc.1`. Package manifests may use ecosystem-native prerelease normalization when required by the registry (`1.0.0-rc.1` on npm, `1.0.0rc1` on PyPI).
- [x] **C-REL-2** — Public feedback window of **≥1 week** on the RC, announced on GitHub Discussions. _Evidence: the window on `1.0.0-rc.5` ran for two weeks, from 2026-11-23 to 2026-12-07, in [Discussion #309](https://github.com/edisonduran/agent-did/discussions/309) (Announcements). It also covered two outside threads: [decentralized-identity/didwebvh#315](https://github.com/decentralized-identity/didwebvh/issues/315) and the IETF Web Bot Auth list. The [triage at close](https://github.com/edisonduran/agent-did/discussions/309#discussioncomment-20224466) found no release-blocking defect and no wire change. The did:webvh answers led to [#313](https://github.com/edisonduran/agent-did/pull/313) and [#314](https://github.com/edisonduran/agent-did/pull/314)._
- [x] **C-REL-3** — `v1.0.0` tag only after every criterion above is met. _Evidence: tag `v1.0.0` on `6f58cbdf` (PR #337), pushed 2026-12-19 after every blocking criterion was ticked and the 21 `main` runs on that commit were green. [Publish run 50548765422](https://github.com/edisonduran/agent-did/actions/runs/50548765422) published the two npm packages under `latest` with provenance and the seven PyPI packages, and attached the nine SBOMs; [registry smoke 50549104728](https://github.com/edisonduran/agent-did/actions/runs/50549104728) ran QUICKSTART.md against the published `1.0.0` on Linux x64/arm64, macOS and Windows (30/30 jobs)._
- [x] **C-REL-4** — Release note and README status update coordinated with the tag. Broad public announcement is optional and should follow the visibility gates in `docs/archive/Estrategia-Divulgacion-2-Semanas-Agent-DID.md`. _Evidence: GitHub Release [v1.0.0](https://github.com/edisonduran/agent-did/releases/tag/v1.0.0) marked Latest; README, QUICKSTART, SECURITY.md and the package READMEs name the published `1.0.0` (this PR, after the release PR #337)._
- [x] **C-REL-5** — Wire freeze held from `1.0.0-rc.5` to `v1.0.0`: signed and hashed bytes unchanged. _Evidence: between tag `v1.0.0-rc.5` and the release commit, the only fixture changes are additions to `fixtures/http-verification-vectors.json` (84 → 101 vectors, PRs #306, #307, #325 and #332) and its digest in `fixtures/wire-freeze.json`; the 84 rc.5 vectors are byte for byte the same and the other ten pinned fixtures did not change. `node scripts/check-wire-freeze.js` passes (11 fixtures) and `CI — Wire Freeze` is green on `main`. No SDK change touches a signature base, the canonicalization, the did:webvh log format or hash URIs ([CHANGELOG.md](../CHANGELOG.md) `1.0.0`). Rules in [DEPRECATION-POLICY.md](DEPRECATION-POLICY.md)._

### 2.11 Roadmap Consistency

- [x] **C-ROADMAP-1** — README roadmap statuses reconciled against current implementation evidence before `1.0.0-rc.1`.
- [x] **C-ROADMAP-2** — Any roadmap item still open but not included in `1.0.0` is explicitly documented as post-1.0 scope.
- [x] **C-ROADMAP-3** — Any roadmap item claimed as part of `1.0.0` has a linked implementation, CI, or release artifact proving readiness.

---

## 3. Work Plan (3 Sprints)

> Detailed and tracked as GitHub issues under the `v1.0.0` milestone. The executed issue map is archived in [_bmad-output/planning-artifacts/RELEASE-1.0-ISSUE-PACK.md](../_bmad-output/planning-artifacts/RELEASE-1.0-ISSUE-PACK.md).

> Status sync (2026-05-09): Sprint 0 foundation issues `#48`, `#51`, `#52`, and `#67`-`#71` are closed in GitHub. The signature-level API gate from `#60` shipped via PR `#93` and the issue is now closed. Post-merge milestone audit: there are no open PRs against the release branch, and the open `v1.0.0` milestone now consists of normalized Sprint 1 issues `#73`-`#75`, `#77`-`#81`, and `#95`-`#98`; canonical Sprint 2 issues `#82`-`#90`; plus follow-up issue `#91`. During milestone normalization, duplicate tracker items `#72` and `#76` were superseded by `#87` and `#84` respectively and then closed. Since that sync, the normalized Sprint 1 issue set has been implemented on the release branch, including the adversarial review, resolver HA workflow, API freeze, SBOM/provenance, explicit integration evidence, migration guides, and the docs/security sweep fencing EVM/testnet assumptions outside core `1.0.0`. The current execution path for Sprint 2 is to cut `1.0.0-rc.1` directly. Follow-up issue `#91` remains the live blocker for the stable `v1.0.0` tag only: `C-QA-8` is not yet met because the 30-day green window on `main` must be re-established for `CI — TypeScript SDK & RFC-001 Conformance`, `CI — Python SDK & RFC-001 Conformance`, and `CI - Microsoft Agent Framework Integration`. Based on the refreshed `main` audit after merge `#94`, the limiting workflow is currently the Python core validation workflow; if the 10 core validation workflows stay green from the successful `main` run at `2026-05-08T21:52:35Z`, the earliest timestamp at which `C-QA-8` can be satisfied is `2026-06-07T21:52:35Z`.

> Status sync (2026-11-01): S2-1 and S2-2 are done. Tag `v1.0.0-rc.1` (`ce743761`) published `1.0.0-rc.1` to npm under dist-tag `next` and `1.0.0rc1` to PyPI for all eight core packages. The RC includes a breaking HTTP signature-base change (`"@signature-params"`, RFC 9421 §2.5) and raises the npm runtime floor to Node.js 22. Next Sprint 2 steps are S2-3 (clean install smokes), S2-4 (demo on the RC) and S2-5 (feedback window).

> Status sync (2026-11-02): S2-3 is done (`C-QA-9`, PR #109). Next are S2-4 (demo on the RC) and S2-5 (feedback window).

> Security release (2026-11-02): tag `v1.0.0-rc.2` publishes `1.0.0-rc.2` / `1.0.0rc2` for all eight core packages to fix [GHSA-g97p-4qrw-9hvf](https://github.com/edisonduran/agent-did/security/advisories/GHSA-g97p-4qrw-9hvf). `1.0.0-rc.1` / `1.0.0rc1` are deprecated on npm and yanked on PyPI. `C-QA-9` stays closed only after `registry-install-smoke.yml` is re-run green against `1.0.0-rc.2` / `1.0.0rc2`.

> Release candidate (2026-11-03): tag `v1.0.0-rc.3` (`b3b57421`) publishes `1.0.0-rc.3` / `1.0.0rc3` for all eight core packages. It is a breaking RC: did:webvh v1.0 logs through the DIF reference implementations ([ADR-002](ADR-002-did-webvh-v1.0-Implementation.md)), RFC 9421 HTTP Message Signatures, RFC 8785 (JCS) `documentRef` canonicalization, verified `documentRef` resolution and salted metadata commitments; see the rc.2 → rc.3 migration guides. `registry-install-smoke.yml` is green against `1.0.0-rc.3` / `1.0.0rc3` on every npm and PyPI combination ([run 41686138816](https://github.com/edisonduran/agent-did/actions/runs/41686138816)), so `C-QA-9` stays closed.

> Release candidate (2026-11-04): tag `v1.0.0-rc.4` (`a4fbe778`) publishes `1.0.0-rc.4` / `1.0.0rc4` for the eight core packages. It changes the SDK API (Ed25519 `AgentSigner` controller, `AgentDidClient`, EVM adapter moved to the optional `@agentdid/evm`) but not the wire format, so rc.3 and rc.4 interoperate; see the rc.3 → rc.4 migration guides. `registry-install-smoke.yml` is green against `1.0.0-rc.4` / `1.0.0rc4` on every npm and PyPI combination ([run 41775433323](https://github.com/edisonduran/agent-did/actions/runs/41775433323)), so `C-QA-9` stays closed. The first run (41775231212) failed because the workflow's inline quickstart still used the removed `ethers` signer API; the workflow was fixed, not the SDK.

> Release candidate (2026-11-16): tag `v1.0.0-rc.5` (`76b4f736`) publishes `1.0.0-rc.5` / `1.0.0rc5` for the eight core packages and the new `agent-did-mcp` ([publish run 43951258789](https://github.com/edisonduran/agent-did/actions/runs/43951258789)). It is a breaking RC (payload signature prefix, controller binding, Multikey documents, the `Agent-DID` request header, A2A 1.0 cards; see the rc.4 → rc.5 migration guides) and freezes the wire until `v1.0.0` ([DEPRECATION-POLICY.md](DEPRECATION-POLICY.md)). It fixes [GHSA-jrfh-2gph-x8hf](https://github.com/edisonduran/agent-did/security/advisories/GHSA-jrfh-2gph-x8hf), [GHSA-mw8q-f77r-qhrr](https://github.com/edisonduran/agent-did/security/advisories/GHSA-mw8q-f77r-qhrr) and [GHSA-54mg-ghhc-7r3j](https://github.com/edisonduran/agent-did/security/advisories/GHSA-54mg-ghhc-7r3j); earlier npm releases are deprecated. `registry-install-smoke.yml` is green against `1.0.0-rc.5` / `1.0.0rc5` on every npm and PyPI combination, `agent-did-mcp` included ([run 43952980346](https://github.com/edisonduran/agent-did/actions/runs/43952980346)), so `C-QA-9` stays closed. The first run (43952571853) failed because the workflow's inline quickstarts did not pass the `verificationMethodId` that rc.5 requires; the workflow was fixed, not the packages.

> Stable release (2026-12-19): tag `v1.0.0` (`6f58cbdf`) publishes `1.0.0` for the nine core packages ([publish run 50548765422](https://github.com/edisonduran/agent-did/actions/runs/50548765422)); npm `latest` points to `1.0.0` and a plain `pip install` selects it. No wire change since `1.0.0-rc.5` (`C-REL-5`). Every blocking criterion is closed; `C-DEMO-3` is recommended and stays open.

> Release prep (2026-12-19): the release PR bumps the nine packages to `1.0.0`, writes the `1.0.0` changelog entry and the rc.5 → 1.0 migration guides, marks RFC-001 as version `1.0` (Stable) and ticks `C-DOC-1`, `C-DOC-6` and `C-REL-5`. Still open: `C-REL-3` (the `v1.0.0` tag) and `C-REL-4` (release note and README install/status lines once the packages are on npm and PyPI); `C-DEMO-3` is recommended and does not block.

> Gate audit (2026-12-14): `C-QA-8` is closed. The 10 core workflows have no failed run on `main` from `2026-11-14T19:59:25Z` to the audit (632 runs, 24 of them cancelled by a newer push). Still open for stable: `C-DOC-1` (the `1.0.0` changelog entry), `C-DOC-6` (README wording), `C-REL-3`, `C-REL-4` and `C-REL-5`, all closed with the `v1.0.0` tag; `C-DEMO-3` is recommended and does not block.

> Gate audit (2026-11-16, after the `1.0.0-rc.5` publication): `C-QA-8` restarted again. `CI — LangChain Python Integration`, `CI — CrewAI Integration`, `CI - Semantic Kernel Integration` and `CI - Microsoft Agent Framework Integration` failed on `main` on 2026-11-12, and `CI - Semantic Kernel Integration` failed on `main` at `2026-11-14T19:42:43Z` (`b2982da5`); all 10 core workflows are green on their latest `main` runs. If `main` stays green, `C-QA-8` closes no earlier than `2026-12-14T19:59:25Z`. `C-OPS-1` evidence refreshed (weekly drill resumed 2026-11-02). Still open for stable: `C-SPEC-3`, `C-API-3`, `C-QA-2`, `C-QA-8`, `C-OPS-2`, `C-SUPPLY-1`, `C-DOC-1`, `C-DOC-4`, `C-DOC-6` and `C-REL-2`..`C-REL-5`; `C-DEMO-1` and `C-DEMO-2` closed the same day (demo on rc.5).

> Gate audit (2026-11-01): section 2 checkboxes reconciled against repository and GitHub Actions evidence. `C-QA-8` restarted: `CI — Python SDK & RFC-001 Conformance`, `CI — LangChain Python Integration` and `CI - Microsoft Agent Framework Integration` failed on `main` at `2026-11-01T14:42:04Z` (`f99d35b6`) and are green since `2026-11-01T15:41:59Z` (`d86b54d0`); every other CI workflow is green on its latest `main` run. If `main` stays green, `C-QA-8` closes no earlier than `2026-12-01T15:41:59Z`. Because the CI workflows run only on push/PR, there were no `main` runs between 2026-05-16 and 2026-11-01. Still open for stable: `C-SPEC-3`, `C-API-3`, `C-QA-2`, `C-QA-8`, `C-OPS-2`, `C-SUPPLY-1`, `C-DOC-1`, `C-DOC-4`, `C-DOC-6`, `C-DEMO-*` and `C-REL-2`..`C-REL-4`.

### Sprint 0 — Scope Freeze and Release Foundation

Goal: align the post-ADR-001 release scope so Sprints 1 and 2 can execute without re-litigating standards approval, EVM centrality, or optional integrations. **Not blocked by any PR currently in review.**

| ID | Task | Suggested owner | Criteria covered |
|---|---|---|---|
| S0-1 | Publish this `RELEASE-1.0-CRITERIA.md` (✅ created) | tech-writer | C-DOC-* |
| S0-2 | Create root `CHANGELOG.md` with a per-package section (✅ root created; ✅ **Packages** section in every entry) | tech-writer | C-DOC-1 |
| S0-3 | Audit release-critical CI pipelines: green ≥30 days? File an issue per failure | qa | C-QA-8 |
| S0-4 | Inventory `TODO`/`FIXME`/`@deprecated`/`@internal` across SDKs and integrations | dev | C-API-3 |
| S0-5 | Initial public API snapshot artifacts and verification commands for TS and Python — baseline | architect + dev | C-API-1, C-API-2 |
| S0-6 | Explicit inventory of pending breaking changes that **must** land before 1.0 | architect | C-API-1 |
| S0-7 | Tentative compatibility matrix (package × package) | architect | C-INTEROP-4 |
| S0-8 | Confirm `fixtures/` is consumed by both TS and Python CI on every PR | qa | C-INTEROP-2 |
| S0-9 | Reconcile README roadmap with shipped evidence and classify open items as core `1.0`, optional profile, or post-`1.0` | pm + architect + tech-writer | C-ROADMAP-1, C-ROADMAP-2, C-ROADMAP-3 |
| S0-10 | Record the final scope decision: EVM/on-chain is excluded from core `1.0.0`; mark F2-06 as deferred future re-evaluation | maintainer + architect | C-ROADMAP-2 |

### Sprint 1 — Core Hardening

Goal: close every core quality, security and supply-chain gap for the `did:webvh` default path and shipped integrations.

| ID | Task | Suggested owner | Criteria covered |
|---|---|---|---|
| S1-1 | Implement breaking changes from S0-6 inventory (last train) | dev | C-API-1 |
| S1-2 | Mark `__all__` (Py) and explicit exports (TS) → API surface frozen | dev | C-API-1, C-API-3 |
| S1-3 | Adversarial review (BMad task `adversarial-review`) over crypto/signing | qa | C-QA-10 |
| S1-4 | Resolver HA drill scheduled in GitHub Actions (weekly cron) | architect | C-OPS-1 |
| S1-5 | Raise coverage where missing (targets C-QA-1/2/3) | qa + dev | C-QA-1, C-QA-2, C-QA-3 |
| S1-6 | SBOM (CycloneDX) in each package build | architect | C-SUPPLY-1 |
| S1-7 | SLSA L2 provenance via OIDC for npm/PyPI publish | architect | C-SUPPLY-2, C-SUPPLY-3 |
| S1-8 | Migration guide 0.x→1.0 (TS and Python) with executable `before/after` | tech-writer + dev | C-API-4, C-DOC-2 |
| S1-9 | Final docs/security sweep to remove EVM/testnet assumptions from core release messaging | qa + tech-writer | C-ROADMAP-2, C-DOC-* |
| S1-10 | E2E anti-replay, key rotation, revocation, SSRF for core paths | qa | C-QA-4..7 |

### Sprint 2 — Pre-Release and Tag

Goal: cut the appropriate prerelease (`beta` only if contract-shaping feedback is still expected, otherwise `rc`), gather focused validation feedback, and tag core `1.0.0`.

| ID | Task | Suggested owner | Criteria covered |
|---|---|---|---|
| S2-1 | Cut `1.0.0-rc.1` as the first prerelease for the stable path; only fall back to `1.0.0-beta.1` if maintainers explicitly reopen contract-shaping work | dev | C-REL-1 |
| S2-2 | Publish `1.0.0-rc.1` to npm/PyPI under dist-tag `next` / pre-release | dev | C-REL-1 |
| S2-3 | Clean smoke install of the core packages from public registries | qa | C-QA-9 |
| S2-4 | `agent-did-in-action` demo serving the RC | dev | C-DEMO-1, C-DEMO-2 |
| S2-5 | Focused RC feedback window (≥1 week) with GitHub Discussions as the canonical reference | pm | C-REL-2 |
| S2-6 | Mark RFC-001 as `Stable` in `INDEX.md` and the document header | tech-writer | C-SPEC-1 |
| S2-7 | `DEPRECATION-POLICY.md` updated with strict SemVer post-1.0 | tech-writer | C-DOC-3 |
| S2-8 | `v1.0.0` tag + consolidated release notes + final publication | dev + pm | C-REL-3 |
| S2-9 | README `1.0` badge/status update and release note; broader announcement only if visibility gates are met | pm | C-REL-4, C-DOC-6 |

#### Release Tag Plan

Every coordinated cut uses a single monorepo release tag with ecosystem-native version normalization. The release candidates `rc.1` to `rc.5` declared `1.0.0-rc.N` (npm) and `1.0.0rcN` (PyPI) under tag `v1.0.0-rc.N`. The stable release:

1. npm packages declare `1.0.0`.
2. Python packages declare `1.0.0`.
3. The coordinated release tag is `v1.0.0`.
4. `.github/workflows/publish-release-train.yml` is the coordinated publication entrypoint for the core release train.
5. npm prereleases publish under dist-tag `next` and a stable tag under `latest` (the workflow decides from the tag); PyPI packages publish the version the Python manifests declare, so a plain `pip install` selects `1.0.0` once it is published.
6. Legacy `sdk-v*` and `sdk-python-v*` tags remain package-specific workflows for SDK-only publication paths and are not the coordinated core release tag.

---

## 4. Post-1.0 Change Rules

From `1.0.0` onward **strict SemVer** applies, per [DEPRECATION-POLICY.md](DEPRECATION-POLICY.md):

- **MAJOR (`2.0.0`)**: any incompatible change to a SDK's public API or the DID Document format.
- **MINOR (`1.x.0`)**: backwards-compatible new functionality.
- **PATCH (`1.0.x`)**: backwards-compatible bugfix or documentation errata.
- **RFC errata**: handled through the C-SPEC-4 procedure without a major bump as long as it does not alter normative behavior.

---

## 5. Document State

This document is updated at the close of each Sprint. The *Criteria covered* column traces every task back to a checkbox in section 2.

**Next expected revision:** none planned for `1.0`; post-`1.0` releases follow [DEPRECATION-POLICY.md](DEPRECATION-POLICY.md) and [SDK-Release-Checklist.md](SDK-Release-Checklist.md).
