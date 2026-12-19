# agent-did-sdk Migration Guide: 1.0.0rc5 -> 1.0.0

Behavior changes between `1.0.0rc5` and `1.0.0`. There is **no wire change**: payload signatures, HTTP request signatures, DID documents, did:webvh logs and hash URIs made by rc5 verify in `1.0.0`, and the other way round.

Only one change needs code: writing did:webvh log entries while pre-rotation is active (section 1). Code that never passed `next_update_keys` when creating a DID is not affected. The change is the same in the TypeScript SDK ([sdk/MIGRATION-1.0-rc.5-to-1.0.md](../sdk/MIGRATION-1.0-rc.5-to-1.0.md)).

## 1. did:webvh pre-rotation: every entry commits to the next keys

Pre-rotation is active when the DID was created with `CreateDidWebvhOptions(next_update_keys=...)`, or when a later entry committed to keys, and no entry has ended it since. While it is active, each entry is signed with a committed key, and that key becomes the controller key.

In rc5, an entry written with a committed key could leave the commitments in force. In `1.0.0`, as RFC-001 §6.6 item 8 now states, every operation that writes an entry while pre-rotation is active must commit to new keys. These `AgentDidClient` methods take a keyword-only `next_update_keys: list[str] | None`:

- `update_did_document(did, patch, *, controller_signer=None, next_update_keys=None)`
- `add_verification_method(did, *, controller_signer=None, next_update_keys=None, signer=None, relationships=None)`
- `rotate_verification_method(did, *, controller_signer=None, next_update_keys=None, signer=None, emergency=False)`
- `retire_verification_method(did, key_id, *, controller_signer=None, next_update_keys=None, emergency=False)`
- `set_did_webvh_witnesses(did, witness, *, controller_signer=None, next_update_keys=None)`
- `rotate_controller_key(did, new_controller_signer, *, next_update_keys=None, controller_signer=None)` (the parameter was already there)

`next_update_keys` holds the public keys (Ed25519 multikeys) committed for the entry after this one:

- **Omitted (`None`) while pre-rotation is active:** the call raises `DidWebvhError` with `code == "invalidInput"` and writes nothing. In rc5, `rotate_controller_key` accepted it and kept the commitments in force.
- **An empty list** ends pre-rotation: later entries are signed with the controller key again, with no commitment.
- **A key the log has already used in `updateKeys`** (including the key that signs this entry) is refused with `invalidInput`. Commit to new keys.
- **When pre-rotation is not active**, omitting `next_update_keys` leaves it off, as before.

`revoke_did` (deactivation) takes no `next_update_keys`: a deactivated DID has no next entry.

Before:

```python
# rc5: K1 was committed at creation; this entry is signed with K1 and sets no new commitment
await client.update_did_document(did, UpdateAgentDocumentParams(description="v2"), controller_signer=K1)
```

After:

```python
from agent_did_sdk import AgentSigner, UpdateAgentDocumentParams, encode_public_key_multibase


async def multikey(signer: AgentSigner) -> str:
    return encode_public_key_multibase(await signer.get_public_key())


# 1.0.0: the entry signed with K1 commits to K2 (the next operational key) and R1 (a recovery key kept offline)
await client.update_did_document(
    did,
    UpdateAgentDocumentParams(description="v2"),
    controller_signer=K1,
    next_update_keys=[await multikey(K2), await multikey(R1)],
)
```

A recovery key that has never signed an entry can be committed again in every entry, so the pattern "next operational key plus one or two offline recovery keys" keeps working: commit to the next operational key and the same unused recovery keys each time. Once a recovery key signs an entry, it is spent like any other.

`await client.get_did_webvh_controller_keys(did)` returns `update_keys` and `next_key_hashes`. A non-empty `next_key_hashes` means pre-rotation is active and the next write needs `next_update_keys`.

### Deprecated class methods

`AgentIdentity.update_did_document`, `AgentIdentity.rotate_verification_method` and the other class-level lifecycle methods are deprecated (removed in 2.0) and do not accept `next_update_keys`. On a DID with pre-rotation active, call the same method on an `AgentDidClient` instead.

---

## 2. Nothing else changes for callers

- **Wire:** the 84 HTTP verification vectors of rc5 are unchanged. The 17 added since (101 in all) pin behavior the SDK already had: the HTTP verification code did not change. `fixtures/wire-freeze.json` records it.
- **Public API:** the names in `agent_did_sdk.__all__` are the public API ([DEPRECATION-POLICY.md](../docs/DEPRECATION-POLICY.md), "Public API Contract"). Submodules such as `agent_did_sdk.core` or `agent_did_sdk.webvh.adapter` are internal and may change in any release: import from `agent_did_sdk`.
- **Dependencies:** `http-message-signatures` 3.1.0. Python 3.10 or later, and the same platform support as rc5 (no Alpine/musl or Windows ARM64).
- **Install:** `1.0.0` is not a prerelease, so a plain `pip install agent-did-sdk` selects it once it is on PyPI; pinning `==1.0.0rc5` keeps you on the release candidate.
- **SemVer:** from `1.0.0`, a breaking change to the API or the wire needs a new major version ([DEPRECATION-POLICY.md](../docs/DEPRECATION-POLICY.md)).

See also [CHANGELOG.md](../CHANGELOG.md) (`1.0.0`) and [RFC-001 §6.6 item 8](../docs/RFC-001-Agent-DID-Specification.md), which states the write-side pre-rotation rules.
