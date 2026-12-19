# @agentdid/sdk Migration Guide: 1.0.0-rc.5 -> 1.0.0

Behavior changes between `1.0.0-rc.5` and `1.0.0`. There is **no wire change**: payload signatures, HTTP request signatures, DID documents, did:webvh logs and hash URIs made by rc.5 verify in `1.0.0`, and the other way round.

Only one change needs code: writing did:webvh log entries while pre-rotation is active (section 1). Code that never passed `nextUpdateKeys` when creating a DID is not affected.

## 1. did:webvh pre-rotation: every entry commits to the next keys

Pre-rotation is active when the DID was created with `webvh.nextUpdateKeys`, or when a later entry committed to keys, and no entry has ended it since. While it is active, each entry is signed with a committed key, and that key becomes the controller key.

In rc.5, an entry written with a committed key could leave the commitments in force. In `1.0.0`, as RFC-001 §6.6 item 8 now states, every operation that writes an entry while pre-rotation is active must commit to new keys:

| Operation | Options type |
|---|---|
| `client.updateDidDocument(did, patch, options)` | `DidWebvhEntryOptions` (new) |
| `client.addVerificationMethod(did, options)` | `AddVerificationMethodOptions` (extends `DidWebvhEntryOptions`) |
| `client.rotateVerificationMethod(did, options)` | `RotateVerificationMethodOptions` (extends `DidWebvhEntryOptions`) |
| `client.retireVerificationMethod(did, keyId, options)` | `RetireVerificationMethodOptions` (extends `DidWebvhEntryOptions`) |
| `client.setDidWebvhWitnesses(did, witness, options)` | `DidWebvhEntryOptions` (new) |
| `client.rotateControllerKey(did, options)` | `RotateControllerKeyOptions` (`nextUpdateKeys` was already there, optional) |

Each takes `nextUpdateKeys: string[]`, the public keys (Ed25519 multikeys) committed for the entry after this one:

- **Omitted while pre-rotation is active:** the call throws `DidWebvhError` with code `invalidInput` and writes nothing. In rc.5, `rotateControllerKey` accepted it and kept the commitments in force.
- **An empty array** ends pre-rotation: later entries are signed with the controller key again, with no commitment.
- **A key the log has already used in `updateKeys`** (including the key that signs this entry) is refused with `invalidInput`. Commit to new keys.
- **When pre-rotation is not active**, omitting `nextUpdateKeys` leaves it off, as before.

`revokeDid` (deactivation) takes no `nextUpdateKeys`: a deactivated DID has no next entry.

Before:

```ts
// rc.5: K1 was committed at creation; this entry is signed with K1 and sets no new commitment
await client.updateDidDocument(did, { description: 'v2' }, { controllerSigner: K1 });
```

After:

```ts
import { encodePublicKeyMultibase, type AgentSigner } from '@agentdid/sdk';

const multikey = async (signer: AgentSigner) => encodePublicKeyMultibase(await signer.getPublicKey());

// 1.0.0: the entry signed with K1 commits to K2 (the next operational key) and R1 (a recovery key kept offline)
await client.updateDidDocument(
  did,
  { description: 'v2' },
  { controllerSigner: K1, nextUpdateKeys: [await multikey(K2), await multikey(R1)] }
);
```

A recovery key that has never signed an entry can be committed again in every entry, so the pattern "next operational key plus one or two offline recovery keys" keeps working: commit to the next operational key and the same unused recovery keys each time. Once a recovery key signs an entry, it is spent like any other.

`client.getDidWebvhControllerKeys(did)` returns `updateKeys` and `nextKeyHashes`. A non-empty `nextKeyHashes` means pre-rotation is active and the next write needs `nextUpdateKeys`.

### Deprecated static methods

`AgentIdentity.updateDidDocument`, `AgentIdentity.rotateVerificationMethod` and the other static lifecycle methods are deprecated (removed in 2.0) and their option types do not include `nextUpdateKeys`. On a DID with pre-rotation active, call the same method on an `AgentDidClient` instead.

---

## 2. Nothing else changes for callers

- **Wire:** the 84 HTTP verification vectors of rc.5 are unchanged. The 17 added since (101 in all) pin behavior the SDK already had: the HTTP verification code did not change. `fixtures/wire-freeze.json` records it.
- **Public API:** what `@agentdid/sdk` exports from its entry point is the public API ([DEPRECATION-POLICY.md](../docs/DEPRECATION-POLICY.md), "Public API Contract"). Deep imports such as `@agentdid/sdk/dist/...` are internal: the `exports` map already blocked them in rc.5, and from `1.0.0` the contract is written down.
- **Dependencies:** `didwebvh-ts` 3.2.1, `http-message-signatures` 1.1.2 and `jose` 6.3.1. Node.js 22.12 or later, as in rc.5.
- **SemVer:** from `1.0.0`, a breaking change to the API or the wire needs a new major version ([DEPRECATION-POLICY.md](../docs/DEPRECATION-POLICY.md)).

See also [CHANGELOG.md](../CHANGELOG.md) (`1.0.0`) and [RFC-001 §6.6 item 8](../docs/RFC-001-Agent-DID-Specification.md), which states the write-side pre-rotation rules.
