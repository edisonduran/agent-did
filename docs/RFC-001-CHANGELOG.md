# RFC-001 Changelog

This document tracks normative and materially relevant editorial changes to RFC-001 independently from the ecosystem release train tracked in [../CHANGELOG.md](../CHANGELOG.md).

> **Current canonical text:** [RFC-001-Agent-DID-Specification.md](RFC-001-Agent-DID-Specification.md), version `1.0` (Stable). It supersedes `1.0-rc.5` and `0.3-pivot-pattern-on-webvh`.

---

## [Unreleased]

## [1.0] - 2026-12-19 (1.0.0)

Status Stable. No change to signed or hashed bytes since `1.0-rc.5`; the changes below are clarifications, two requirements moved from the informative §8.1 into the normative sections, new test vectors and one write-side rule (§6.6 item 8).

### Result

- §6.5 item 4, clarification: a host whose last label is a number (decimal, or `0x` hexadecimal) is read as an IPv4 address and is in normalized form only as a canonical dotted-decimal address. The text required a canonical IPv4 address but also allowed any lowercase ASCII host, so `0x5d.0xb8.0xd8.0x22` could be read as allowed; the reference SDKs and the `reject-url-non-canonical-ipv4` vector already rejected it. No change in what the reference SDKs accept or reject.
- §6.5 item 6: new vectors pin that the `(keyid, nonce)` pair is recorded only after verification (`accept-valid-after-forged-same-nonce`) and kept through `expires` inclusive (`reject-replayed-at-expires`). They use a new `steps` field of `fixtures/http-verification-vectors.json`. Nine `reject-url-*-literal` vectors sign the URL as written, so a verifier that skips the URL form rule finds a valid signature and only the rule rejects them. Reported by a third-party reader in `[RFC]` #127.
- §6.1 / §6.5 item 6 / §8 (security review for C-SPEC-3, #310): the two requirements that only the informative §8.1 stated are now in the normative sections. §6.1 states whole-log verification of a `did:webvh` log (SCID, `versionId` and `entryHash` chain, proofs by authorized keys, no fallback on an integrity failure) instead of pointing to §8.1 item 2. §6.5 item 6 requires verifier instances that accept requests for the same agents to share the replay record, and states that a pair is kept until `expires` inclusive, as the `reject-replayed-at-expires` vector already pinned. §8.1 adds no MUST-level requirement: it restates these with references, and item 1 states that verification is authentication only. §8.1 adds that fields outside the covered components are unauthenticated (item 8), that the sender chooses what a verifier fetches, with recommended fetch limits (item 9), that a holder of a valid key can fill a replay store (item 4), and that a held log already defeats rollback (item 3, §6.6 item 4). The principles of §8 point to the rules that carry them, and item 3 no longer promises immediate revocation. §8.2 adds remote key services, did:webvh witnesses and shared replay store operators. No wire change and no change in what the reference SDKs accept or reject; a deployment with several verifier instances passes them a shared store, as the anti-replay guide already required.
- §6.6 item 8: an implementation that offers pre-rotation MUST set new commitments (or end pre-rotation) in every entry it writes while commitments are in force; it SHOULD NOT commit again to a key the log has already set in `updateKeys`, and MAY commit to the same unused recovery keys in every entry. Write-side only: what a verifier accepts does not change, and no wire change. Both SDKs enforce it.
- §6.5: a request is accepted when any of its labels carries a valid Agent-DID signature, whatever its position; labels that fail, of this profile or another, do not reject it. The text said so only for a signature of another profile. Both SDKs already behaved this way; vectors `accept-second-agent-did-label-valid`, `reject-two-agent-did-labels-first-reason` and `reject-additional-ml-dsa-signature-first-agent-did-invalid` pin it (`[RFC]` #331), and `accept-additional-ml-dsa-signature` / `-first` pin a Web Bot Auth `ml-dsa-44` signature next to a valid Agent-DID one.
- The anti-replay guide states that `keyid_not_bound` means the `keyid` is not a DID URL of the agent DID; a `keyid` of the agent DID that the document does not list is `keyid_not_authorized`.

---

## [1.0-rc.5] - 2026-11-16 (1.0.0-rc.5)

### Result

- §6.6 item 7 defines the binding of a `did:webvh` agent to its controller: the proof of the last log entry must come from a key active under the controller's `capabilityInvocation`, checked now for every link of the chain, failing closed (`controller_not_bound`). §4.2 and §6.2 point to it.
- §4.2 / §6.6 item 3: a key deactivated by rotation is removed from every verification relationship; verifiers reject it even when an older document lists it.
- §6.6 item 4: a held `did:webvh` log is replaced only by an extension of it; no fallback source for `did:webvh`.
- §7.2: `signMessage` signs `agent-did/v1/message\n` plus the payload (domain separation from HTTP request signatures and log proofs), and the Ed25519 verification rule is stated (`fixtures/ed25519-verification-vectors.json`).
- §6.5 item 4: the request URL of an HTTP signature must be in normalized form (lowercase ASCII host, no user information or fragment, only unreserved, sub-delimiter, `:`, `@` and percent-encoded characters in the path and query, no dot segments, canonical IP hosts). Signers refuse other URLs and verifiers reject them (`url_not_normalized`), so implementations with different URL parsers derive the same signature base. New vectors in `fixtures/http-verification-vectors.json`.
- §6.5 item 3: `nonce` is 1 to 256 characters of `A-Z a-z 0-9 . _ ~ + / = -`; verifiers reject other values (`params_missing`). Replay stores key a nonce by its `keyid`, and a nonce without spaces keeps that key unambiguous. New vectors in `fixtures/http-verification-vectors.json`.
- §4.2 / §4.3: `agentMetadata.coreModelHash` and `agentMetadata.systemPromptHash` are OPTIONAL and are stated to be assertions by the controller: a verifier MUST NOT treat absence as a failure, nor a present or matching commitment as evidence of runtime behaviour ([ADR-006](ADR-006-Wire-Alignment-rc5.md) D-8c, `[RFC]` #250).
- §4.4 (new): the `AgentMetadataCredential`, a VC Data Model 2.0 credential in which the controller states the agent's metadata (all or some members), secured with an `eddsa-jcs-2022` Data Integrity proof by an `assertionMethod` key of the controller. Its form, proof and verification order (with reason codes) are normative; it is presented out of band and never fetched during resolution. §2.1 adds VC Data Model 2.0 and the EdDSA cryptosuites; §7.2 lists the new vectors ([ADR-006](ADR-006-Wire-Alignment-rc5.md) D-8d, `[RFC]` #251).
- §6.5 items 1 to 3: the agent DID moves from a bare-String `Signature-Agent` header to `Agent-DID`, a Structured Field Dictionary keyed by signature label, covered as `"agent-did";key="<label>"` (RFC 9421 §2.1.2). The member of the signature's label must be a String without parameters; `Signature-Agent` is no longer read. This removes the collision with the `Signature-Agent` header of the IETF Web Bot Auth draft, and both profiles can sign one request under different labels. New vectors in `fixtures/http-verification-vectors.json` ([ADR-006](ADR-006-Wire-Alignment-rc5.md) D-8a, `[RFC]` #248).
- §4.1.1 / §4.2 / §6.2.2 / §6.6 item 3: a verification method MAY carry `revoked` (emergency revocation, `https://w3id.org/security#revoked`), which requires `deactivated` and an inline `@context` term (the published `v1` context is immutable). A revoked key is not authorized at any stated time, even with time evidence (`key_revoked`). A controller MAY retire a single key (never the last `authentication` or `assertionMethod` key), and a retirement or rotation MAY be an emergency one. §6.2.1.1 states how a verifier derives the composition contract reasons. The A2A Identity Composition Contract now defines the signed Agent Card (A2A 1.0 §8.4 JWS) and its vectors (`fixtures/composition-contract-vectors.json`) (`[RFC]` #257).
- §4.2.1 (new): a controller's document MAY be any DID Core document; the Agent-DID members of §4.2 are required only in the agent's own document. A controller's `capabilityInvocation` and `assertionMethod` are read as DID Core defines them (absolute or relative references, embedded methods; Ed25519 `publicKeyMultibase` keys only), and a controller whose `controller` is a list rejects the chain. §4.2, §6.6 item 7 and §7.3 point to it. No wire change.
- §6.1 / §2.1: did:webvh witnesses. A resolver obtains `did-witness.json` for a log with witnessed entries and rejects the log, with no fallback, when the approvals do not reach a threshold; the reference SDKs create, update and approve witnessed logs. Watchers stay out of scope. The DIF `didwebvh-test-suite` witness scenarios are now resolved, not rejected ([ADR-007](ADR-007-Witnesses-and-Timestamps.md) D-11a, `[RFC]` #262).
- §6.2.2 / §2.1: RFC 3161 timestamp tokens over the raw signature bytes are trusted time evidence, with the checks a verifier applies, the evidence (`genTime` plus `accuracy`) and the reasons for a rejected token (`timestamp_invalid`). New vectors in `fixtures/timestamp-vectors.json` ([ADR-007](ADR-007-Witnesses-and-Timestamps.md) D-11b, `[RFC]` #262). No wire change.
- §6.7 (new): capabilities. A DID grants another DID a scoped, expiring authority with a capability shaped as an Authorization Capability (ZCAP v0.4 data model) and an `eddsa-jcs-2022` proof by a `capabilityDelegation` key; chains attenuate target, actions and expiry, start at a root whose controllers the verifier configures, and are checked in a fixed order with reason codes. A request invokes a capability by covering the new `Agent-DID-Capability` field with a `capabilityInvocation` key (§6.5 item 2 points to it). No per-capability revocation in 1.0 ([ADR-008](ADR-008-Delegation-OAuth-and-MCP.md) D-12a/b, `[RFC]` #265).
- §6.8 (new): OAuth client authentication with the DID key: a JWT client assertion (`typ` `client-authentication+jwt`, `aud` the issuer identifier only, `alg` `EdDSA` or `Ed25519`) signed by an `authentication` key, the JWKS and Client ID Metadata Document an authorization server reads, and the checks of a server that knows Agent-DID. §2.1 adds RFC 7515, 7519, 8037 and 9864; ZCAP, RFC 7523bis, the Client ID Metadata Document draft and MCP authorization are informative. New vectors in `fixtures/delegation-vectors.json` ([ADR-008](ADR-008-Delegation-OAuth-and-MCP.md) D-12c/e/f, `[RFC]` #265). Additive: existing signatures are unchanged.
- Composition contract §3.1 (signed Agent Cards, `[RFC]` #266): the signing input drops the A2A 1.0 default values before JCS (A2A 1.0 §8.4.1, field presence of `specification/a2a.proto` v1.0.1); members A2A 1.0 does not define are covered as they are. Before, the card was canonicalized as served and signers were asked not to emit default values, so cards with them did not verify in other A2A implementations. The reference SDKs' card signatures are cross-checked with the official A2A Python SDK. New `payloads` vectors in `fixtures/composition-contract-vectors.json`.
- Protocol and SDK API separated (`[RFC]` #273): RFC-001 states only the protocol. The SDK API text (§7 minimum API, §7.3 mapping, §7.4 onboarding flow, §7.5 expected errors, and the API names in §4.2.1, §4.4, §6.2.1.1, §6.2.1.3 and §6.2.2) moved to the non-normative [SDK-API-Guide.md](SDK-API-Guide.md). §7 is now "Interoperability" and §7.3 points to the guide. §6.2.1.1 requires the members of an identity-composition rejection, not the names under which an SDK exposes them. §6.2.3 (new) defines payload signatures, which §7.2 stated only as a convention of `signMessage`; the signed bytes do not change. No wire change.
- §8.2 (new, `[RFC]` #274): Privacy Considerations. What each party learns (relying parties, log hosts, shared resolvers, capability servers, authorization servers, time-stamping authorities, anyone reading the public log), correlation through the stable DID, exposed and permanent metadata, resolution revealing who verifies, verifier records, delegation chains and timestamps, with mitigations: pairwise DIDs per relying party (still linked by a shared controller), minimal metadata, metadata credentials presented only where needed, local resolution and caching, minimal verifier records. New requirements are SHOULD only.
- Editorial: the footer license is `Apache-2.0` (it said `MIT`, while the repository has been Apache-2.0 since 2026-03-22); §7.3 says `verifyHistoricalSignature` was removed in rc.5 instead of deprecated.
- Wire change: payload signatures, HTTP request signatures (§6.5) and the content of rotated documents change in rc.5; the wire freeze of [DEPRECATION-POLICY.md](DEPRECATION-POLICY.md) starts at this release.

---

## [1.0-rc.4] - 2026-11-04 (1.0.0-rc.4)

### Decision Trigger

- The RFC named `did:webvh`, RFC 9421, JCS and HMAC commitments without pinning versions, described lifecycle operations without saying who may authorize them, and did not require that our logs verify in other resolvers. The text lagged behind the rc.3 implementation.

### Result

- Version `0.3-pivot-pattern-on-webvh` becomes `1.0-rc.4`; status is "Release candidate"; BCP 14 keyword statement added.
- New §2.1 Normative References pin did:webvh v1.0, DID Core v1.0, RFC 9421, RFC 8941, RFC 9530, RFC 8785, RFC 8032, RFC 2104 and BCP 14, and point to the External Conformance Matrix for evidence.
- New MUST in §6.1: `did:webvh` documents and logs MUST be verifiable by any conforming did:webvh v1.0 resolver without Agent-DID-specific code.
- New §6.6 Lifecycle Authorization: updates, rotation and revocation are log entries proven by an `updateKey` in force before the entry; no keys derived from public data; revocation is final. §6.3 and §6.4 refer to it.
- §4.3 (salted commitments) and §6.5 (RFC 9421 profile) were added earlier in the rc.3 train and are unchanged; §10 now lists them and §6.1/§6.6 among the conformance items.
- Normative strengthening only: no wire-format change relative to the rc.3 implementation.

---

## [security-considerations-by-flow] - Unreleased

### Result

- Added informative §8.1 "Security considerations by flow", summarizing the interoperability-relevant points of [Threat-Model.md](Threat-Model.md). No normative or wire-format change.
- §7.2 lists the new HTTP verification vectors (`fixtures/http-verification-vectors.json`) and states three conventions the vectors rely on (salt written as hex text, bytes signed by `signMessage`, rejection instead of an exception for a `keyid` outside `assertionMethod`). No wire-format change.
- New §6.6 item 8: optional did:webvh pre-rotation (`nextKeyHashes`). While commitments are in force the next entry is signed only by a committed key, whose `updateKeys` it sets, and the previously active key can no longer sign. §10 item 6 and the threat model state that it protects only if committed before the compromise. This is what did:webvh v1.0 and both reference libraries already define; no wire-format change, and DIDs that do not use it are unaffected.
- §6.5 items 1 and 2 state what the reference verifiers already required or now require: `Content-Digest` is exactly the single `sha-256` member, and the covered components must start with the seven required ones in order (before, the verifier accepted any order). The signer already emits this form, so signed bytes do not change.
- §6.2.2 items 2 and 3 (key validity at a stated time, new in this train): the log entry that gives a key a `deactivated` time retires it from that entry's `versionTime`, and the `deactivated` time itself is no longer compared with the stated time. Before, a key whose `deactivated` time was after the stated time was indeterminate, and authorized with trusted time evidence earlier than that time, even when the entry that retired it was already in effect. The `deactivated` time is a document value and can be later than the entry's `versionTime` (the SDKs write it with milliseconds next to a `versionTime` in seconds). Two vectors in `fixtures/key-at-time-vectors.json` pin the rule. No wire-format change.

---

## [http-signatures-rfc9421] - 2026-11-03 (1.0.0-rc.3)

### Decision Trigger

- §6.5 required RFC 9421 `@signature-params` binding but described a signature base with non-RFC 9421 lines and a custom `x-request-nonce` header, so other RFC 9421 implementations could not produce or verify Agent-DID signatures.

### Result

- §6.5 now defines an RFC 9421 profile: covered components `"@method" "@authority" "@path" "@query" "content-digest" "date" "signature-agent"`, parameters `created`, `expires`, `nonce`, `keyid`, `alg="ed25519"`, `tag="agent-did"`, the §2.5 signature base, and verifier-side replay protection keyed by `(keyid, nonce)`.
- Breaking for HTTP signatures: rc.2 signatures do not verify under rc.3 and vice versa.

---

## [metadata-commitments-hmac] - 2026-11-03 (1.0.0-rc.3)

### Decision Trigger

- `systemPromptHash` and `coreModelHash` were unsalted SHA-256 digests. For short or predictable values, anyone can confirm a guess by hashing it, which defeats the stated goal of not exposing the prompt.

### Result

- New §4.3 defines salted commitments `hash://hmac-sha256/<hex(HMAC-SHA256(salt, UTF-8(value)))>` with per-commitment 32-byte random salts and an out-of-band disclosure model for auditors.
- §4.2 field descriptions and §8 item 1 now point to §4.3. The unsalted `hash://sha256/` form remains verifiable for older documents.

---

## [errata-document-ref-verification] - 2026-11-03 (1.0.0-rc.3)

### Decision Trigger

- §6.2 allowed fallback/failover during resolution without separating availability failures from integrity failures, and did not require resolvers to check a retrieved document against its registry `documentRef`.

### Result

- §6.2 step 2 now requires resolvers to verify the document `id` and the `hash://sha256/` content hash against the registry `documentRef`, to reject documents that fail, and never to fall back on an integrity failure. Unverifiable reference schemes are rejected unless a deployment opts in.

---

## [errata-document-ref-jcs] - 2026-11-03 (1.0.0-rc.3)

### Decision Trigger

- RFC-001 did not define how `documentRef` content hashes are computed. Both SDKs sorted keys with language-specific rules and normalized timestamps before hashing, which is not a published canonicalization scheme and cannot be reproduced by third-party implementations.

### Result

- §6.1 now requires `documentRef = hash://sha256/<hex(SHA-256(UTF-8(JCS(document))))>` per RFC 8785, with values (including timestamps) hashed as written.
- §7.2 lists the shared `documentRef` and RFC 8785 fixtures.
- References computed under the previous scheme do not match references computed under the new one. See the `1.0.0-rc.2` → `1.0.0-rc.3` migration guides.

---

## [errata-http-signature-params] - 2026-11-01

### Decision Trigger

- The HTTP signature base did not cover `created`, `expires`, `keyid`, or `alg`, so a captured request could be replayed with rewritten time parameters after verifier nonce caches purged the original entry.

### Result

- §6.5 now requires the `"@signature-params"` line in the signature base and lists `x-request-nonce` as a covered component.
- Signatures produced under the previous base do not verify under the corrected base.

---

## [stable-promotion-1.0.0-rc.1] - 2026-05-08

### Decision Trigger

- Sprint 1 hardening, API freeze, and release-train evidence were completed for the core `did:webvh` path.
- The release train moved into the `1.0.0-rc.1` freeze, so the RFC text needed to stop presenting itself as an open Public Review contract.

### Result

- RFC-001 document header was promoted from Public Review to Stable.
- `docs/INDEX.md` now classifies RFC-001 as Stable.
- RFC governance now includes an explicit errata procedure for post-`1.0` corrections.
- Stable in this repository means the release contract is frozen; it does not claim W3C, DIF, or external standards-body approval.

---

## [0.3-pivot-pattern-on-webvh] - 2026-05-06

### Decision Trigger

- Public review feedback in `decentralized-identity/didwebvh#277` exposed a structural mismatch between the current RFC text, the shipped SDK behavior, and the project positioning.
- ADR-001 accepted the pivot to Agent-DID as an application pattern on top of `did:webvh`.

### Planned Normative Changes

- `did:webvh` becomes the recommended/default DID method for agent identifiers.
- `did:agent` is removed as a standalone DID method from RFC-001.
- EVM anchoring moves out of the normative reference architecture into an optional deployment profile.
- The A2A Identity Composition Contract, `agentMetadata` extension, and HTTP Message Signatures profile remain the normative differentiators of Agent-DID.
- Compliance no longer requires mandatory on-chain/off-chain separation.

### Planned Document Moves

- Move the EVM ABI/reference registry material to `RFC-001-EVM-Profile.md`.
- Update `PHILOSOPHY.md`, `README.md`, `QUICKSTART.md`, and `RFC-001-Compliance-Checklist.md` to align with the pivot.

### Rationale

- The codebase already produces agent identities on existing DID methods rather than a live `did:agent` method implementation.
- A single recommended method removes positioning ambiguity and aligns the project with the `did:webvh` ecosystem.
- The pivot preserves the project value at the application layer instead of competing at the DID method layer.

### Phase Status

- ADR recorded and accepted.
- Core RFC sections refactored to make `did:webvh` the normative default method.
- Optional EVM profile extracted to `RFC-001-EVM-Profile.md`.
- README, PHILOSOPHY, and QUICKSTART aligned to the `did:webvh` default positioning without overstating current SDK automation.
- The A2A Identity Composition Contract now includes the canonical `did:webvh` controller-to-agent recursion model and keeps unknown-method handling as a compatibility fallback.
- Compliance initially reflected the post-pivot reality: core runtime was short of `did:webvh` conformance, and implementation tracking was opened in issue `#64`.
- The TypeScript SDK now resolves `did:webvh` via `did.jsonl` in the universal resolver / HTTP bootstrap path and creates canonical `did:webvh` identities by default, auto-bootstrapping a local `did:webvh` controller root while keeping `did:agent` only as an explicit compatibility mode.
- The Python SDK now resolves `did:webvh` via `did.jsonl` in the universal resolver / HTTP bootstrap path and mirrors the same canonical default-create/bootstrap behavior, closing direct cross-SDK parity on the web-native path.
- Both SDKs now wire controller-chain resolution into signature verification, rejecting inactive/unresolvable controller roots while preserving key-purpose enforcement for active chains.
- Shared interoperability fixtures now include both legacy and `did:webvh` vectors, and both SDKs validate those vectors under the controller-chain-aware verification model.
- Python RFC-001 conformance now passes end-to-end against the canonical `did:webvh` default profile, and the compliance checklist was updated to mark all MUST controls as PASS.
- Both SDKs now support candidate-URL failover for `did:webvh` DID-log fetches in the production HTTP resolver profile, and the HA smoke drills now exercise the canonical web-native path instead of only the legacy registry/RPC path.
- Both SDKs now retain per-revision document snapshots internally and can export canonical `did:webvh` lifecycle state as `did.jsonl`, allowing local lifecycle flows to produce a persistable DID-log artifact instead of only in-memory audit metadata.
- Both SDKs can now import that exported `did:webvh` DID log back into runtime state, restoring the latest document plus the base audit trail after process reset; the remaining P2 gap is persistence/recovery outside the in-memory process boundary.
- Both SDKs now also support file-backed save/load wrappers around that `did:webvh` DID log, closing the local persistence/recovery loop for process restarts and leaving real external endpoint coverage as the next unresolved production-hardening slice.
- Both SDKs now expose source-backed DID-log persistence/recovery hooks on top of the resolver document-source abstraction, so external storage adapters can plug into the same `did:webvh` export/import path without forcing filesystem-only persistence.
- Both SDKs now ship a concrete filesystem-backed `DIDDocumentSource` adapter for document and raw `did:webvh` DID-log roundtrips, closing the first reusable storage-adapter implementation over the new source-backed persistence hooks.
- Both SDKs now also ship opt-in external `did:webvh` smoke wrappers parameterized by URL/DID so maintainers can validate real network resolution against published logs without binding the baseline conformance suite to a third-party endpoint.
- Both SDKs now load a repo-managed public `did:webvh` smoke-target manifest by default, backed by a checked-in `did.jsonl` fixture published through raw GitHub plus a jsDelivr mirror, while preserving explicit env-var overrides for alternate manifests and local/private validation.
- Both SDKs now extend `HttpDIDDocumentSource` into a writable remote adapter that can store DID documents and raw `did:webvh` DID logs over HTTP(S), providing the first non-filesystem concrete remote backend over the source-backed persistence contract.
- Both SDKs now also ship a `BearerTokenHttpDIDDocumentSource` wrapper that injects bearer or custom token headers into the existing HTTP adapter flow, covering authenticated API/gateway storage backends without adding provider SDKs.
- Both SDKs now also ship a presigned/object-storage style adapter that separates public read URLs from upload/write URLs, covering the common CDN + presigned PUT/POST backend pattern without adding provider-specific SDK dependencies.
- The presigned/object-storage adapter now splits document reads from DID-log reads as well, and both SDKs now ship an `S3CompatibleDIDDocumentSource` that maps DID references into bucket/object-key layouts plus optional presigned uploads for S3-compatible backends without pulling in provider SDKs.
- Both SDKs now also ship an `AwsSigV4S3DIDDocumentSource` that signs S3-compatible GET/PUT/POST requests with AWS Signature Version 4, landing the first authenticated provider-specific managed backend on top of the new storage-adapter stack without adding AWS SDK dependencies.
- Maintainer communication to contributors remains intentionally deferred until the broader doc-alignment work after RFC v0.3.