#!/usr/bin/env node
/**
 * Regenerates fixtures/http-verification-vectors.json: the Agent-DID HTTP verification vectors
 * of RFC-001 §6.5. Unlike fixtures/interop-vectors.json (one valid request), this set pins the
 * rejection rules: every negative vector differs from the valid request by ONE change and is
 * re-signed when the change touches signed material, so the rule under test is the only reason
 * to reject.
 *
 * The output is deterministic. The two Ed25519 seeds below are TEST-ONLY keys. They are public
 * on purpose so that anyone can re-create and extend the vectors; they sign nothing real.
 * The signature base is built here independently of the SDKs (RFC 9421 §2.5).
 *
 * Usage: node scripts/regenerate-http-verification-vectors.js
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const KEY1_SEED = '7958271424af3c751ae144db07922b9d56e8a4a7d8f5e373389d015ff6e752b2';
const KEY2_SEED = 'c7a8e4fffc86dadfc9f4818635119d8409ac8636155da999e981b9c821dd6ca8';
const NONCE = 'a36ac89f07c664f989ce3dab9eeecb2b';

const PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

function privateKeyObject(seedHex) {
  return crypto.createPrivateKey({
    key: Buffer.concat([PKCS8_PREFIX, Buffer.from(seedHex, 'hex')]),
    format: 'der',
    type: 'pkcs8'
  });
}

function publicKeyBytes(seedHex) {
  const der = crypto.createPublicKey(privateKeyObject(seedHex)).export({ format: 'der', type: 'spki' });
  return der.subarray(der.length - 32);
}

function sign(message, seedHex) {
  return crypto.sign(null, Buffer.from(message, 'utf-8'), privateKeyObject(seedHex));
}

const B58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function base58Encode(bytes) {
  let num = BigInt('0x' + Buffer.from(bytes).toString('hex'));
  let result = '';
  while (num > 0n) {
    result = B58_ALPHABET[Number(num % 58n)] + result;
    num /= 58n;
  }
  for (const b of bytes) {
    if (b === 0) result = '1' + result;
    else break;
  }
  return result;
}

function multibase(seedHex) {
  return `z${base58Encode(Buffer.concat([Buffer.from([0xed, 0x01]), publicKeyBytes(seedHex)]))}`;
}

function contentDigest(body) {
  return `sha-256=:${crypto.createHash('sha256').update(body || '', 'utf-8').digest().toString('base64')}:`;
}

// A keyed component (RFC 9421 §2.1.2) is { name, key }: the Dictionary member `key` of header `name`
const AGENT_DID_COMPONENT = { name: 'agent-did', key: 'sig1' };
const FULL_COMPONENTS = ['@method', '@authority', '@path', '@query', 'content-digest', 'date', AGENT_DID_COMPONENT];
const componentName = (c) => (typeof c === 'string' ? c : c.name);
const componentIdentifier = (c) => (typeof c === 'string' ? `"${c}"` : `"${c.name}";key="${c.key}"`);

// --- Fixture identities -------------------------------------------------------------------
const DID = 'did:webvh:QmHttpVerifyFixtureScid:verify.example:agents:fixture-bot';
const OTHER_DID = 'did:webvh:QmHttpVerifyOtherScid:verify.example:agents:other-bot';
const CONTROLLER = 'did:webvh:QmHttpVerifyControllerScid:verify.example:organizations:fixture-controller';
const KEY1 = `${DID}#key-1`;
const KEY2 = `${DID}#key-2`;

const NOW = 1704067230; // 2024-01-01T00:00:30Z
const CREATED = NOW - 10;
const EXPIRES = NOW + 50;
const DATE = 'Mon, 01 Jan 2024 00:00:20 GMT';
const REQUEST = {
  method: 'POST',
  url: 'https://api.example.com/v1/verify?mode=fixture',
  body: '{"fixture":true}'
};

// --- Independent RFC 9421 §2.5 signature base ---------------------------------------------
function authorityOf(url) {
  const u = new URL(url);
  return u.host; // the WHATWG URL parser drops the scheme's default port
}

// Splits a Dictionary field into its members' source text (enough for these fixtures: no `,` inside members)
// and returns the text of member `key`, which is its serialization when the field is already canonical.
function dictionaryMember(fieldValue, key) {
  for (const member of fieldValue.split(',').map((m) => m.trim())) {
    const eq = member.indexOf('=');
    const name = eq === -1 ? member.split(';')[0] : member.slice(0, eq);
    if (name === key) return eq === -1 ? `?1${member.slice(name.length)}` : member.slice(eq + 1);
  }
  throw new Error(`missing dictionary member ${key}`);
}

function componentValue(component, request, headers) {
  if (typeof component !== 'string') {
    return dictionaryMember(componentValue(component.name, request, headers), component.key);
  }
  const name = component;
  // `request.components` overrides the derived components: the "-literal" vectors sign the URL as written
  if (request.components && request.components[name] !== undefined) return request.components[name];
  switch (name) {
    case '@method': return request.method;
    case '@authority': return authorityOf(request.url);
    case '@path': return new URL(request.url).pathname || '/';
    case '@query': return new URL(request.url).search || '?';
    default: {
      const key = Object.keys(headers).find((k) => k.toLowerCase() === name);
      if (key === undefined) throw new Error(`missing header for component ${name}`);
      return headers[key];
    }
  }
}

function signatureParams({ components, created, expires, nonce, keyid, alg, tag }) {
  const parts = [];
  if (created !== undefined) parts.push(`created=${created}`);
  if (expires !== undefined) parts.push(`expires=${expires}`);
  if (nonce !== undefined) parts.push(`nonce="${nonce}"`);
  if (keyid !== undefined) parts.push(`keyid="${keyid}"`);
  if (alg !== undefined) parts.push(`alg="${alg}"`);
  if (tag !== undefined) parts.push(`tag="${tag}"`);
  return `(${components.map(componentIdentifier).join(' ')})${parts.map((p) => `;${p}`).join('')}`;
}

/**
 * Builds a request's headers. `signedRequest` is what the signer saw; the vector's `request`
 * can differ from it (the "request differs" vectors).
 */
function buildHeaders({ signedRequest = REQUEST, agent = DID, seed = KEY1_SEED, headers = {}, params = {}, signOverride, label = 'sig1' }) {
  const allHeaders = {
    'Agent-DID': `${label}="${agent}"`,
    'Date': DATE,
    'Content-Digest': contentDigest(signedRequest.body),
    ...headers
  };
  const p = {
    components: label === 'sig1' ? FULL_COMPONENTS : [...FULL_COMPONENTS.slice(0, -1), { name: 'agent-did', key: label }],
    created: CREATED,
    expires: EXPIRES,
    nonce: NONCE,
    keyid: KEY1,
    alg: 'ed25519',
    tag: 'agent-did',
    ...params
  };
  const sp = signatureParams(p);
  const lines = p.components.map((c) => `${componentIdentifier(c)}: ${componentValue(c, signedRequest, allHeaders)}`);
  lines.push(`"@signature-params": ${sp}`);
  const base = lines.join('\n');
  const signature = signOverride ? signOverride(base) : sign(base, seed);
  return {
    headers: {
      'Signature': `${label}=:${signature.toString('base64')}:`,
      'Signature-Input': `${label}=${sp}`,
      ...allHeaders
    },
    signatureBase: base
  };
}

// --- Vectors ------------------------------------------------------------------------------
const vectors = [];

function add(id, rule, description, { request = REQUEST, expected, now, maxCreatedSkewSeconds, maxSignatureLifetimeSeconds, build, headersTransform, expectedSequence, steps }) {
  const built = build ? build : buildHeaders({});
  const headers = headersTransform ? headersTransform({ ...built.headers }) : built.headers;
  const vector = { id, rule, description, request };
  if (now !== undefined) vector.now = now;
  if (maxCreatedSkewSeconds !== undefined) vector.maxCreatedSkewSeconds = maxCreatedSkewSeconds;
  if (maxSignatureLifetimeSeconds !== undefined) vector.maxSignatureLifetimeSeconds = maxSignatureLifetimeSeconds;
  vector.headers = headers;
  if (built.signatureBase !== undefined) vector.signatureBase = built.signatureBase;
  if (steps !== undefined) vector.steps = steps;
  else if (expectedSequence !== undefined) vector.expectedSequence = expectedSequence;
  else vector.expected = expected;
  vectors.push(vector);
}

/** Splits a URL as written with the RFC 3986 Appendix B expression, without any normalization. */
function literalComponents(url) {
  const m = /^(([^:/?#]+):)?(\/\/([^/?#]*))?([^?#]*)(\?([^#]*))?(#(.*))?/u.exec(url);
  const authority = m[4].replace(/^[^@]*@/u, '');
  return { '@authority': authority, '@path': m[5] || '/', '@query': m[6] ?? '?' };
}

const dropHeader = (name) => (h) => {
  delete h[name];
  return h;
};

// Accepted requests
add('valid', '§6.5', 'The baseline request: every rule holds.', { expected: true });

{
  const req = { ...REQUEST, url: 'https://api.example.com/v1/verify' };
  add('accept-no-query', '§6.5 item 4 (@query)', 'A request without a query signs `@query` as `?`.', {
    request: req,
    build: buildHeaders({ signedRequest: req }),
    expected: true
  });
}
{
  const req = { ...REQUEST, url: 'https://api.example.com:443/v1/verify?mode=fixture' };
  add('accept-explicit-default-port', '§6.5 item 4 (@authority)', 'An explicit default port (:443) is dropped from `@authority`.', {
    request: req,
    build: buildHeaders({ signedRequest: { ...REQUEST, url: 'https://api.example.com/v1/verify?mode=fixture' } }),
    expected: true
  });
}
{
  const req = { ...REQUEST, url: 'https://api.example.com:8443/v1/verify?mode=fixture' };
  add('accept-non-default-port', '§6.5 item 4 (@authority)', 'A non-default port stays in `@authority`.', {
    request: req,
    build: buildHeaders({ signedRequest: req }),
    expected: true
  });
}
add('accept-additional-component', '§6.5 item 2', 'Additional covered components MAY follow the seven required ones.', {
  build: buildHeaders({
    headers: { 'Content-Type': 'application/json' },
    params: { components: [...FULL_COMPONENTS, 'content-type'] }
  }),
  expected: true
});
{
  const built = buildHeaders({});
  add('accept-reserialized-signature-params', '§6.5 item 4', 'The `@signature-params` line is re-serialized from the parsed `Signature-Input`: extra spaces between the covered components do not change the signature base.', {
    build: built,
    headersTransform: (h) => {
      h['Signature-Input'] = h['Signature-Input'].replace('("@method" "@authority"', '("@method"   "@authority"');
      return h;
    },
    expected: true
  });
}
add('accept-header-names-case-insensitive', '§6.5 item 1', 'Header field names are matched case-insensitively.', {
  headersTransform: (h) => {
    const out = {};
    for (const [k, v] of Object.entries(h)) out[k.toLowerCase()] = v;
    return out;
  },
  expected: true
});

// A second signature from another profile on the same request (§6.5, paragraph after the items). The IETF Web
// Bot Auth WG plans its post-quantum transition as one classical and one ML-DSA-44 signature per request, each under
// its own label; several verifiers there rejected the whole request because of the signature they could not check.
// The extra signature here is a Web Bot Auth one (`tag="web-bot-auth"`, `alg="ml-dsa-44"`). Its bytes are
// deterministic filler of the ML-DSA-44 signature length (2420 bytes), not a real signature: an Agent-DID verifier
// never verifies it, so it must accept the request on the valid Agent-DID signature alone, whatever the order.
const ML_DSA_44_SIGNATURE_LENGTH = 2420;
function fillerBytes(label, length) {
  const blocks = [];
  for (let i = 0; blocks.length * 32 < length; i++) {
    blocks.push(crypto.createHash('sha256').update(`${label}:${i}`).digest());
  }
  return Buffer.concat(blocks).subarray(0, length);
}
function withForeignMlDsaSignature(built, { first }) {
  const label = 'sig2';
  const keyid = fillerBytes('web-bot-auth-keyid', 32).toString('base64url');
  const input = `${label}=("@authority" "signature-agent";key="${label}");created=${CREATED};expires=${EXPIRES};nonce="${NONCE}";keyid="${keyid}";alg="ml-dsa-44";tag="web-bot-auth"`;
  const signature = `${label}=:${fillerBytes('web-bot-auth-ml-dsa-44', ML_DSA_44_SIGNATURE_LENGTH).toString('base64')}:`;
  const join = (own, foreign) => (first ? `${foreign}, ${own}` : `${own}, ${foreign}`);
  return {
    headers: {
      ...built.headers,
      'Signature': join(built.headers['Signature'], signature),
      'Signature-Input': join(built.headers['Signature-Input'], input),
      'Signature-Agent': `${label}="https://signer.example/.well-known/http-message-signatures-directory"`
    },
    signatureBase: built.signatureBase
  };
}
add('accept-additional-ml-dsa-signature', '§6.5 (other profiles)', 'A valid Agent-DID signature `sig1`, followed by a Web Bot Auth signature `sig2` with `alg="ml-dsa-44"` that the verifier does not check (filler bytes of the ML-DSA-44 signature length). The request is accepted on `sig1`.', {
  build: withForeignMlDsaSignature(buildHeaders({}), { first: false }),
  expected: true
});
add('accept-additional-ml-dsa-signature-first', '§6.5 (other profiles)', 'The same two signatures with the Web Bot Auth `sig2` listed first in `Signature` and `Signature-Input`. The order does not matter: the request is accepted on `sig1`.', {
  build: withForeignMlDsaSignature(buildHeaders({}), { first: true }),
  expected: true
});

// Several Agent-DID signatures on one request (§6.5, paragraph after the items; reasons: Anti-Replay guide,
// "Verifying"). Any label that carries a valid Agent-DID signature accepts the request; when none does, the reason is
// the one of the first label with `tag="agent-did"`. Each label has its own nonce and a single cause of failure, so
// the verdict and the reason do not depend on the order of the checks. A failing signature is a real Ed25519
// signature by key-1 over the same base with another nonce. Proposed by an independent reader in #331.
const labelNonce = (name) => crypto.createHash('sha256').update(`agent-did-label-nonce:${name}`).digest('hex').slice(0, 32);
function failingSignature(nonce) {
  return (base) => sign(base.replace(`nonce="${nonce}"`, `nonce="${labelNonce('other')}"`), KEY1_SEED);
}
function agentDidLabel(label, nonceName, { fails = false, params = {} } = {}) {
  const nonce = labelNonce(nonceName);
  return buildHeaders({ label, params: { nonce, ...params }, ...(fails ? { signOverride: failingSignature(nonce) } : {}) });
}
function withTwoAgentDidLabels(sig1, sig2) {
  return {
    headers: {
      ...sig1.headers,
      'Agent-DID': `${sig1.headers['Agent-DID']}, ${sig2.headers['Agent-DID']}`,
      'Signature': `${sig1.headers['Signature']}, ${sig2.headers['Signature']}`,
      'Signature-Input': `${sig1.headers['Signature-Input']}, ${sig2.headers['Signature-Input']}`
    },
    signatureBase: sig2.signatureBase
  };
}
add('accept-second-agent-did-label-valid', '§6.5 (several signatures)', 'Two Agent-DID signatures: `sig1` is well formed but does not verify, `sig2` is valid. Any label that carries a valid Agent-DID signature accepts the request, not only the first one.', {
  build: withTwoAgentDidLabels(agentDidLabel('sig1', 'sig1-fails', { fails: true }), agentDidLabel('sig2', 'sig2-valid')),
  expected: true
});
add('reject-two-agent-did-labels-first-reason', '§6.5 (several signatures)', 'Two Agent-DID signatures and both fail: `sig1` is expired (`created` = clock - 290, `expires` = clock - 10) and `sig2` does not verify. The reason is the one of the first Agent-DID label.', {
  build: withTwoAgentDidLabels(
    agentDidLabel('sig1', 'sig1-expired', { params: { created: NOW - 290, expires: NOW - 10 } }),
    agentDidLabel('sig2', 'sig2-fails', { fails: true })
  ),
  expected: false
});
add('reject-additional-ml-dsa-signature-first-agent-did-invalid', '§6.5 (several signatures)', 'As `accept-additional-ml-dsa-signature-first`, but the Agent-DID signature `sig1` does not verify. The Web Bot Auth label comes first and is not an Agent-DID signature, so the reason is the one of `sig1`, not `tag_mismatch`.', {
  build: withForeignMlDsaSignature(agentDidLabel('sig1', 'sig1-after-web-bot-auth', { fails: true }), { first: true }),
  expected: false
});

// Missing headers
add('reject-missing-signature', '§6.5 item 5', 'No `Signature` header.', { headersTransform: dropHeader('Signature'), expected: false });
add('reject-missing-signature-input', '§6.5 item 5', 'No `Signature-Input` header.', { headersTransform: dropHeader('Signature-Input'), expected: false });
add('reject-missing-agent-did', '§6.5 item 1', 'No `Agent-DID` header.', { headersTransform: dropHeader('Agent-DID'), expected: false });
add('reject-legacy-signature-agent', '§6.5 item 1', 'The rc.4 form: the DID as a bare `Signature-Agent` String covered as `"signature-agent"`, no `Agent-DID`. There is no legacy path.', {
  build: (() => {
    const built = buildHeaders({ headers: { 'Signature-Agent': DID }, params: { components: [...FULL_COMPONENTS.slice(0, 6), 'signature-agent'] } });
    delete built.headers['Agent-DID'];
    return built;
  })(),
  expected: false
});
add('reject-missing-date', '§6.5 item 1', 'No `Date` header (the signature covers it).', { headersTransform: dropHeader('Date'), expected: false });
add('reject-missing-content-digest', '§6.5 item 1', 'No `Content-Digest` header.', { headersTransform: dropHeader('Content-Digest'), expected: false });

// Content-Digest
add('reject-digest-mismatch', '§6.5 item 5 (Content-Digest)', 'The body differs from the one `Content-Digest` was computed over.', {
  request: { ...REQUEST, body: '{"fixture":false}' },
  expected: false
});
add('reject-digest-other-algorithm', '§6.5 item 1', '`Content-Digest` uses `sha-512` instead of `sha-256`.', {
  build: buildHeaders({
    headers: { 'Content-Digest': `sha-512=:${crypto.createHash('sha512').update(REQUEST.body, 'utf-8').digest().toString('base64')}:` }
  }),
  expected: false
});

add('reject-digest-with-additional-algorithm', '§6.5 item 1', '`Content-Digest` is a dictionary with `sha-256` and `sha-512`; the profile allows exactly one member, `sha-256`.', {
  build: buildHeaders({
    headers: { 'Content-Digest': `${contentDigest(REQUEST.body)}, sha-512=:${crypto.createHash('sha512').update(REQUEST.body, 'utf-8').digest().toString('base64')}:` }
  }),
  expected: false
});

// Signature parameters
add('reject-foreign-tag', '§6.5 item 3 (tag)', '`tag="web-bot-auth"`: another profile must not be accepted as an Agent-DID signature.', {
  build: buildHeaders({ params: { tag: 'web-bot-auth' } }), expected: false
});
add('reject-missing-tag', '§6.5 item 3 (tag)', 'No `tag` parameter.', { build: buildHeaders({ params: { tag: undefined } }), expected: false });
add('reject-other-alg', '§6.5 item 3 (alg)', '`alg="ecdsa-p256-sha256"` on an Ed25519 signature.', { build: buildHeaders({ params: { alg: 'ecdsa-p256-sha256' } }), expected: false });
add('reject-missing-alg', '§6.5 item 3 (alg)', 'No `alg` parameter.', { build: buildHeaders({ params: { alg: undefined } }), expected: false });
add('reject-missing-nonce', '§6.5 item 3 (nonce)', 'No `nonce` parameter.', { build: buildHeaders({ params: { nonce: undefined } }), expected: false });
add('reject-empty-nonce', '§6.5 item 3 (nonce)', 'An empty `nonce`.', { build: buildHeaders({ params: { nonce: '' } }), expected: false });
add('accept-nonce-token-characters', '§6.5 item 3 (nonce)', 'A `nonce` using every character class of the token grammar `[A-Za-z0-9._~+/=-]`.', {
  build: buildHeaders({ params: { nonce: 'AZaz09._~+/=-' } }), expected: true
});
add('accept-nonce-max-length', '§6.5 item 3 (nonce)', 'A `nonce` of 256 characters, the maximum.', {
  build: buildHeaders({ params: { nonce: 'n'.repeat(256) } }), expected: true
});
add('reject-nonce-with-space', '§6.5 item 3 (nonce)', 'A `nonce` containing a space.', {
  build: buildHeaders({ params: { nonce: 'a36ac89f 07c664f9' } }), expected: false
});
add('reject-nonce-forbidden-character', '§6.5 item 3 (nonce)', 'A `nonce` with a character outside the token grammar (`|`).', {
  build: buildHeaders({ params: { nonce: 'a36ac89f|07c664f9' } }), expected: false
});
add('reject-nonce-too-long', '§6.5 item 3 (nonce)', 'A `nonce` of 257 characters.', {
  build: buildHeaders({ params: { nonce: 'n'.repeat(257) } }), expected: false
});
add('reject-missing-created', '§6.5 item 3 (created)', 'No `created` parameter.', { build: buildHeaders({ params: { created: undefined } }), expected: false });
add('reject-missing-expires', '§6.5 item 3 (expires)', 'No `expires` parameter.', { build: buildHeaders({ params: { expires: undefined } }), expected: false });
add('reject-missing-keyid', '§6.5 item 3 (keyid)', 'No `keyid` parameter.', { build: buildHeaders({ params: { keyid: undefined } }), expected: false });

// Time
add('reject-expired', '§6.5 item 5 (now <= expires)', '`now` is after `expires`.', {
  now: EXPIRES + 1, expected: false
});
add('accept-at-expires', '§6.5 item 5 (now <= expires)', '`now` equals `expires`.', {
  now: EXPIRES, expected: true
});
add('reject-created-in-the-future', '§6.5 item 5 (created skew)', '`created` is later than `now` by more than the allowed skew.', {
  now: NOW, maxCreatedSkewSeconds: 5,
  build: buildHeaders({ params: { created: NOW + 10, expires: NOW + 40 } }), expected: false
});
add('reject-created-in-the-past', '§6.5 item 5 (created skew)', '`created` is earlier than `now` by more than the allowed skew.', {
  now: NOW, maxCreatedSkewSeconds: 5,
  build: buildHeaders({ params: { created: NOW - 10, expires: NOW + 20 } }), expected: false
});
add('accept-created-within-skew', '§6.5 item 5 (created skew)', '`created` is earlier than `now` by exactly the allowed skew.', {
  now: NOW, maxCreatedSkewSeconds: 10,
  build: buildHeaders({ params: { created: NOW - 10, expires: NOW + 20 } }), expected: true
});
add('reject-expires-before-created', '§6.5 item 3 (expires >= created)', '`expires` is earlier than `created` while `now` is still before `expires`.', {
  now: NOW, maxCreatedSkewSeconds: 5,
  build: buildHeaders({ params: { created: NOW + 3, expires: NOW + 2 } }), expected: false
});
add('reject-lifetime-exceeded', 'verifier policy (maxSignatureLifetimeSeconds, default 300)', '`expires - created` is 301 seconds with the default lifetime cap.', {
  now: NOW,
  build: buildHeaders({ params: { created: NOW, expires: NOW + 301 } }), expected: false
});
add('accept-lifetime-at-cap', 'verifier policy (maxSignatureLifetimeSeconds, default 300)', '`expires - created` is exactly 300 seconds.', {
  now: NOW,
  build: buildHeaders({ params: { created: NOW, expires: NOW + 300 } }), expected: true
});

// Key binding and purpose
add('reject-keyid-under-other-did', '§6.5 item 3 (keyid)', '`keyid` is a key of another DID, not of the agent DID. The agent DID document even lists that key under assertionMethod and the signature is valid for it, so only the binding rule can reject it.', {
  build: buildHeaders({ params: { keyid: `${OTHER_DID}#key-1` } }), expected: false
});
add('reject-keyid-not-in-document', '§6.5 item 3 (keyid)', '`keyid` names a fragment the agent DID document does not have.', {
  build: buildHeaders({ params: { keyid: `${DID}#key-9` } }), expected: false
});
add('reject-keyagreement-only-key', '§6.5 item 5 / §6.2.1 (assertionMethod)', '`keyid` is a key listed only under `keyAgreement`, and the signature is valid for it.', {
  build: buildHeaders({ seed: KEY2_SEED, params: { keyid: KEY2 } }), expected: false
});
add('reject-signature-by-other-key', '§6.5 item 5', 'The signature verifies under key-2, not under the `keyid` key-1.', {
  build: buildHeaders({ seed: KEY2_SEED }), expected: false
});
add('reject-tampered-signature', '§6.5 item 5', 'The last byte of the signature is changed.', {
  headersTransform: (h) => {
    const m = /^sig1=:(.+):$/u.exec(h['Signature']);
    const bytes = Buffer.from(m[1], 'base64');
    bytes[bytes.length - 1] ^= 0x01;
    h['Signature'] = `sig1=:${bytes.toString('base64')}:`;
    return h;
  },
  expected: false
});
add('reject-malformed-signature-input', 'RFC 8941', '`Signature-Input` is not a Structured Field dictionary.', {
  headersTransform: (h) => {
    h['Signature-Input'] = h['Signature-Input'].replace('sig1=(', 'sig1=[');
    return h;
  },
  expected: false
});

// The Agent-DID field (§6.5 item 1): a Dictionary whose member for the signature's label is the DID as a String
add('accept-agent-did-other-members', '§6.5 item 1 (Agent-DID)', 'The `Agent-DID` field has a member for another label too; only the member of the signature\'s label counts.', {
  build: buildHeaders({ headers: { 'Agent-DID': `sig0="${OTHER_DID}", sig1="${DID}"` } }), expected: true
});
add('reject-agent-did-not-dictionary', '§6.5 item 1 (Agent-DID)', '`Agent-DID` carries the DID without a label, so it is not a Structured Field Dictionary.', {
  headersTransform: (h) => {
    h['Agent-DID'] = DID;
    return h;
  },
  expected: false
});
add('reject-agent-did-no-member-for-label', '§6.5 item 1 (Agent-DID)', '`Agent-DID` has no member for the signature\'s label (`sig2` instead of `sig1`).', {
  headersTransform: (h) => {
    h['Agent-DID'] = `sig2="${DID}"`;
    return h;
  },
  expected: false
});
add('reject-agent-did-token-member', '§6.5 item 1 (Agent-DID)', 'The member is a Token (`sig1=did:webvh:...`), not a String. Re-signed, so only the member type rule can reject it.', {
  build: buildHeaders({ headers: { 'Agent-DID': `sig1=${DID}` } }), expected: false
});
add('reject-agent-did-member-with-parameters', '§6.5 item 1 (Agent-DID)', 'The member has a parameter (`sig1="did:...";v=1`). Re-signed, so only the parameter rule can reject it.', {
  build: buildHeaders({ headers: { 'Agent-DID': `sig1="${DID}";v=1` } }), expected: false
});
add('reject-agent-did-swapped', '§6.5 item 3 (keyid)', 'The `Agent-DID` member is replaced with another DID after signing; `keyid` is not a key of that DID.', {
  headersTransform: (h) => {
    h['Agent-DID'] = `sig1="${OTHER_DID}"`;
    return h;
  },
  expected: false
});
add('reject-agent-did-component-without-key', '§6.5 item 2', 'The signature covers the whole `"agent-did"` field instead of `"agent-did";key="sig1"`.', {
  build: buildHeaders({ params: { components: [...FULL_COMPONENTS.slice(0, 6), 'agent-did'] } }), expected: false
});
add('reject-agent-did-component-other-label', '§6.5 item 2', 'The signature `sig1` covers `"agent-did";key="sig0"`, the member of another label.', {
  build: buildHeaders({
    headers: { 'Agent-DID': `sig0="${DID}", sig1="${DID}"` },
    params: { components: [...FULL_COMPONENTS.slice(0, 6), { name: 'agent-did', key: 'sig0' }] }
  }),
  expected: false
});

// Required components, one dropped at a time (re-signed, so only the profile check can reject)
for (const component of FULL_COMPONENTS) {
  add(`reject-component-dropped-${componentName(component).replace('@', '')}`, '§6.5 item 2', `The signature does not cover \`${componentIdentifier(component)}\`.`, {
    build: buildHeaders({ params: { components: FULL_COMPONENTS.filter((c) => c !== component) } }),
    expected: false
  });
}

// Required components must come in the order of §6.5 item 2 (re-signed: only the order is wrong)
const swapped = [...FULL_COMPONENTS];
[swapped[1], swapped[2]] = [swapped[2], swapped[1]];
add('reject-components-reordered', '§6.5 item 2', 'Two required components are swapped (`@path` before `@authority`).', {
  build: buildHeaders({ params: { components: swapped } }), expected: false
});
add('reject-components-reversed', '§6.5 item 2', 'The seven required components in reverse order.', {
  build: buildHeaders({ params: { components: [...FULL_COMPONENTS].reverse() } }), expected: false
});
add('reject-additional-component-first', '§6.5 item 2', 'An additional component comes before the required ones; additional components may only follow.', {
  build: buildHeaders({
    headers: { 'Content-Type': 'application/json' },
    params: { components: ['content-type', ...FULL_COMPONENTS] }
  }),
  expected: false
});

// The verified request differs from the signed one
const request2 = (change) => ({ ...REQUEST, ...change });
add('reject-method-differs', '§6.5 item 4', 'The request method differs from the signed one.', { request: request2({ method: 'PUT' }), expected: false });
add('reject-authority-differs', '§6.5 item 4', 'The request host differs from the signed one.', { request: request2({ url: 'https://evil.example.com/v1/verify?mode=fixture' }), expected: false });
add('reject-path-differs', '§6.5 item 4', 'The request path differs from the signed one.', { request: request2({ url: 'https://api.example.com/v1/admin?mode=fixture' }), expected: false });
add('reject-query-differs', '§6.5 item 4', 'The request query differs from the signed one.', { request: request2({ url: 'https://api.example.com/v1/verify?mode=other' }), expected: false });

// Request URL form (§6.5 item 4): only URLs every parser derives the same components from are signed or accepted.
{
  const req = { ...REQUEST, url: "https://api.example.com/v1/caf%C3%A9/a:b@c;d=e,f!$&'()*+~_-?q=hello%20world&r=x/y?z:@!$()*+,;=" };
  add('accept-url-percent-encoded', '§6.5 item 4 (URL form)', 'A path and query with percent-encoded octets and every other character the normalized form allows.', {
    request: req,
    build: buildHeaders({ signedRequest: req }),
    expected: true
  });
}
{
  // Every other IPv6 vector is a rejection, so a verifier that drops the brackets from `@authority` would pass them all
  const req = { ...REQUEST, url: 'https://[2001:db8::1]/v1/verify?mode=fixture' };
  add('accept-url-ipv6-host', '§6.5 item 4 (URL form)', 'An IPv6 host in its RFC 5952 canonical form. `@authority` keeps the brackets: `[2001:db8::1]` (RFC 9421 §2.2.3).', {
    request: req,
    build: buildHeaders({ signedRequest: req }),
    expected: true
  });
}
const URL_FORM_CASES = [
  ['space-in-query', 'https://api.example.com/v1/verify?mode=hello world', 'A space in the query (it must be sent as %20).'],
  ['dot-segment', 'https://api.example.com/v1/../v1/verify?mode=fixture', 'A `..` path segment.'],
  ['encoded-dot-segment', 'https://api.example.com/v1/%2e%2E/v1/verify?mode=fixture', 'A percent-encoded `..` path segment.'],
  ['non-ascii-path', 'https://api.example.com/v1/café?mode=fixture', 'A non-ASCII character in the path (it must be percent-encoded as UTF-8).'],
  ['non-ascii-host', 'https://bücher.example/v1/verify?mode=fixture', 'An internationalized host name that is not in its ASCII (punycode) form.'],
  ['uppercase-host', 'https://API.example.com/v1/verify?mode=fixture', 'An uppercase host name.'],
  ['uppercase-scheme', 'HTTPS://api.example.com/v1/verify?mode=fixture', 'An uppercase scheme.'],
  ['fragment', 'https://api.example.com/v1/verify?mode=fixture#top', 'A fragment.'],
  ['user-info', 'https://user@api.example.com/v1/verify?mode=fixture', 'User information before the host.'],
  ['empty-query', 'https://api.example.com/v1/verify?', 'A `?` with an empty query.'],
  ['apostrophe-in-query', "https://api.example.com/v1/verify?mode='fixture'", "A `'` in the query (it must be sent as %27)."],
  ['bad-percent-encoding', 'https://api.example.com/v1/%zz?mode=fixture', 'A `%` that is not followed by two hex digits.'],
  ['backslash', 'https://api.example.com\\v1\\verify?mode=fixture', 'Backslashes instead of slashes.'],
  ['non-canonical-ipv4', 'https://0x5d.0xb8.0xd8.0x22/v1/verify?mode=fixture', 'An IPv4 host written in hexadecimal.'],
  ['non-canonical-ipv6', 'https://[2001:db8:0:0::1]/v1/verify?mode=fixture', 'An IPv6 host that is not in its RFC 5952 canonical form.'],
  ['leading-zero-port', 'https://api.example.com:0443/v1/verify?mode=fixture', 'A port with a leading zero.']
];
for (const [id, url, description] of URL_FORM_CASES) {
  // Signed over the form a WHATWG parser derives, so only the URL form rule can reject it
  const signed = { ...REQUEST, url: new URL(url).href.replace(/#.*$/u, '') };
  add(`reject-url-${id}`, '§6.5 item 4 (URL form)', `${description} The SDKs refuse to sign such a URL and reject it with \`url_not_normalized\`.`, {
    request: { ...REQUEST, url },
    build: buildHeaders({ signedRequest: signed }),
    expected: false
  });
}
// The same URLs signed over their components as written (RFC 3986 Appendix B split, no normalization). A verifier
// that reads the URL as written and skips the URL form rule finds a valid signature here, so only the rule rejects.
// Left out: cases whose components as written equal the normalized ones (user info, fragment, scheme case, empty
// query, bad percent-encoding: the vectors above already cover them), `backslash` (RFC 3986 reads the whole rest as
// the authority) and `uppercase-host` (RFC 9421 §2.2.3 lowercases `@authority` before any rule applies).
const LITERAL_EXCLUDED = new Set(['backslash', 'uppercase-host']);
const LITERAL_URL_CASES = [];
for (const [id, url, description] of URL_FORM_CASES) {
  if (LITERAL_EXCLUDED.has(id)) continue;
  const components = literalComponents(url);
  const derived = { ...REQUEST, url: new URL(url).href.replace(/#.*$/u, '') };
  const same = ['@authority', '@path', '@query'].every((name) => components[name] === componentValue(name, derived, {}));
  if (same) continue;
  LITERAL_URL_CASES.push(id);
  add(`reject-url-${id}-literal`, '§6.5 item 4 (URL form)', `${description} Signed over the components as written (\`@authority\` ${components['@authority']}, \`@path\` ${components['@path']}, \`@query\` ${components['@query']}), so only the URL form rule can reject it.`, {
    request: { ...REQUEST, url },
    build: buildHeaders({ signedRequest: { ...REQUEST, url, components } }),
    expected: false
  });
}

// Replay
add('reject-replayed-nonce', '§6.5 item 6', 'The same request is verified twice with one nonce store: the second `(keyid, nonce)` is a replay.', {
  expectedSequence: [true, false]
});
{
  // A forged request (valid in every other respect) carries the nonce of the valid one and arrives first
  const valid = buildHeaders({});
  const forged = { ...valid.headers };
  const sig = Buffer.from(/^sig1=:(.+):$/u.exec(forged['Signature'])[1], 'base64');
  sig[sig.length - 1] ^= 0x01;
  forged['Signature'] = `sig1=:${sig.toString('base64')}:`;
  add('accept-valid-after-forged-same-nonce', '§6.5 item 6 (record only after verification)', 'One nonce store: a forged request with the nonce of the valid one is rejected, then the valid request is accepted (the forged one did not record the pair), then the valid request again is a replay.', {
    build: valid,
    steps: [
      { headers: forged, expected: false, reason: 'signature_invalid' },
      { expected: true },
      { expected: false, reason: 'nonce_replayed' }
    ]
  });
}
add('reject-replayed-at-expires', '§6.5 item 6 (record until expires)', 'One nonce store: the request is accepted at `clock`, and the same request at `now == expires`, still within its validity (see `accept-at-expires`), is a replay: the pair is kept through `expires`.', {
  steps: [
    { expected: true },
    { now: EXPIRES, expected: false, reason: 'nonce_replayed' }
  ]
});

// --- Output -------------------------------------------------------------------------------
// --- Rejection reasons (HttpSignatureRejection) ---------------------------------------------
const REASONS = {
  'reject-missing-signature': 'missing_headers',
  'reject-missing-signature-input': 'missing_headers',
  'reject-missing-agent-did': 'missing_headers',
  'reject-legacy-signature-agent': 'missing_headers',
  'reject-agent-did-not-dictionary': 'malformed_headers',
  'reject-agent-did-no-member-for-label': 'signed_component_missing',
  'reject-agent-did-token-member': 'malformed_headers',
  'reject-agent-did-member-with-parameters': 'malformed_headers',
  'reject-agent-did-swapped': 'keyid_not_bound',
  'reject-agent-did-component-without-key': 'components_missing',
  'reject-agent-did-component-other-label': 'components_missing',
  'reject-missing-date': 'signed_component_missing',
  'reject-missing-content-digest': 'digest_mismatch',
  'reject-digest-mismatch': 'digest_mismatch',
  'reject-digest-other-algorithm': 'digest_mismatch',
  'reject-digest-with-additional-algorithm': 'digest_mismatch',
  'reject-foreign-tag': 'tag_mismatch',
  'reject-missing-tag': 'tag_mismatch',
  'reject-other-alg': 'alg_unsupported',
  'reject-missing-alg': 'alg_unsupported',
  'reject-missing-nonce': 'params_missing',
  'reject-empty-nonce': 'params_missing',
  'reject-nonce-with-space': 'params_missing',
  'reject-nonce-forbidden-character': 'params_missing',
  'reject-nonce-too-long': 'params_missing',
  'reject-missing-created': 'params_missing',
  'reject-missing-expires': 'params_missing',
  'reject-missing-keyid': 'params_missing',
  'reject-expired': 'expired',
  'reject-created-in-the-future': 'created_skew',
  'reject-created-in-the-past': 'created_skew',
  'reject-expires-before-created': 'expires_before_created',
  'reject-lifetime-exceeded': 'lifetime_exceeded',
  'reject-keyid-under-other-did': 'keyid_not_bound',
  'reject-keyid-not-in-document': 'keyid_not_authorized',
  'reject-keyagreement-only-key': 'keyid_not_authorized',
  'reject-signature-by-other-key': 'signature_invalid',
  'reject-tampered-signature': 'signature_invalid',
  'reject-malformed-signature-input': 'malformed_headers',
  'reject-components-reordered': 'components_order',
  'reject-components-reversed': 'components_order',
  'reject-additional-component-first': 'components_order',
  'reject-method-differs': 'signature_invalid',
  'reject-authority-differs': 'signature_invalid',
  'reject-path-differs': 'signature_invalid',
  'reject-query-differs': 'signature_invalid',
  'reject-two-agent-did-labels-first-reason': 'expired',
  'reject-additional-ml-dsa-signature-first-agent-did-invalid': 'signature_invalid'
};
for (const component of FULL_COMPONENTS) {
  REASONS[`reject-component-dropped-${componentName(component).replace('@', '')}`] = 'components_missing';
}
for (const [id] of URL_FORM_CASES) {
  REASONS[`reject-url-${id}`] = 'url_not_normalized';
}
for (const id of LITERAL_URL_CASES) {
  REASONS[`reject-url-${id}-literal`] = 'url_not_normalized';
}
for (const vector of vectors) {
  if (vector.steps) {
    continue; // each step states its own verdict and reason
  } else if (vector.expectedSequence) {
    vector.expectedReasons = vector.expectedSequence.map((ok) => (ok ? null : 'nonce_replayed'));
  } else if (vector.expected === false) {
    if (!REASONS[vector.id]) throw new Error(`no reason for ${vector.id}`);
    vector.reason = REASONS[vector.id];
  }
}

const fixture = {
  formatVersion: 1,
  description: 'Agent-DID HTTP verification vectors (RFC-001 §6.5): accepted and rejected requests. Each rejected vector differs from the valid one by a single change and is re-signed when that change touches signed material. Generated by scripts/regenerate-http-verification-vectors.js.',
  usage: 'For each vector: build the agent DID document from `keys` (every key is a verification method listed under its `relationships`), register it in a resolver, create a client whose clock returns `now` (the vector\'s own, else `clock`), and verify `request` with `headers` and a fresh nonce store whose own clock returns the same time.`expected` is the verdict and, for a rejection, `reason` is the `HttpSignatureRejection` a detailed verifier reports; `expectedSequence` is the sequence of verdicts (and `expectedReasons` the reasons, null for an accepted one) when the same request is verified repeatedly with ONE nonce store. `steps` is a sequence of verifications with ONE nonce store: each step verifies `request` with its own `headers` (else the vector\'s) at its own `now` (else the vector\'s, else `clock`), moving the clock of the client and of the store to that time, and states its own `expected` and, for a rejection, `reason`. Unless a vector gives its own, use the default verifier policy (skew 300 s, lifetime 300 s).',
  keysNote: 'TEST-ONLY Ed25519 keys. The seeds are public on purpose; they sign nothing real.',
  clock: NOW,
  did: DID,
  otherDid: OTHER_DID,
  controller: CONTROLLER,
  keys: {
    'key-1': { id: KEY1, seedHex: KEY1_SEED, publicKeyMultibase: multibase(KEY1_SEED), relationships: ['authentication', 'assertionMethod'] },
    'key-2': { id: KEY2, seedHex: KEY2_SEED, publicKeyMultibase: multibase(KEY2_SEED), relationships: ['keyAgreement'] },
    'foreign-key': { id: `${OTHER_DID}#key-1`, seedHex: KEY1_SEED, publicKeyMultibase: multibase(KEY1_SEED), relationships: ['assertionMethod'] }
  },
  vectors
};

const out = JSON.stringify(fixture, null, 2) + '\n';
const outPath = path.join(__dirname, '..', 'fixtures', 'http-verification-vectors.json');
fs.writeFileSync(outPath, out);
console.log(`Wrote ${outPath} (${vectors.length} vectors: ${vectors.filter((v) => v.expected === true).length} accepted)`);
