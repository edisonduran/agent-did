#!/usr/bin/env node
/**
 * Fails when the live docs state a release version that the manifests do not declare.
 *
 * Two kinds of claims are checked, against two sources of truth:
 *
 *   1. Train claims ("the current train is X": the badge, "release train" lines, the criteria
 *      table, the SECURITY.md supported-version rows) must equal the version the manifests declare.
 *   2. Published claims ("X is published") must equal the last PUBLISHED version: the manifest
 *      version once its `v<version>` git tag exists, the release before it until then (the previous
 *      RC for a release candidate, the last RC of the same base for a stable version). Without tags
 *      (a shallow clone) both are accepted, and the output says so.
 *
 * Pinned install commands (`pip install agent-did-sdk==X`, `@agentdid/sdk@X`) are train claims while
 * the train is a release candidate, as before. Once the manifests declare a stable version they are
 * published claims: a command can only install what the registries have.
 *
 * The manifests themselves (npm and PyPI packages of the release train) must agree with each other.
 * Historical mentions (migration guide names, CHANGELOG entries, "since rc.3") are not claims and
 * are not matched. The rules are explicit, below: extend them when a doc gains a new claim.
 *
 * Usage: node scripts/check-version-consistency.js
 */

const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const root = path.resolve(__dirname, '..');
const read = (file) => fs.readFileSync(path.join(root, file), 'utf8');
const errors = [];
const fail = (message) => errors.push(message);

// --- Manifests --------------------------------------------------------------------------------
const NPM_PACKAGES = ['sdk/package.json', 'integrations/langchain/package.json'];
const PYTHON_PACKAGES = [
  'sdk-python/pyproject.toml',
  'integrations/a2a/pyproject.toml',
  'integrations/crewai/pyproject.toml',
  'integrations/langchain-python/pyproject.toml',
  'integrations/mcp/pyproject.toml',
  'integrations/microsoft-agent-framework/pyproject.toml',
  'integrations/semantic-kernel/pyproject.toml'
];

const npmVersion = (file) => JSON.parse(read(file)).version;
const pythonVersion = (file) => {
  const match = /^version\s*=\s*"([^"]+)"/mu.exec(read(file));
  return match ? match[1] : undefined;
};

/** Parses `1.0.0`, `1.0.0-rc.5` (npm) or `1.0.0rc5` (PyPI) into { base, rc }; rc is null for a stable version. */
function parseVersion(text) {
  const match = /^(\d+\.\d+\.\d+)(?:-rc\.|rc)?(\d+)?$/u.exec(text);
  if (!match) return undefined;
  return { base: match[1], rc: match[2] === undefined ? null : Number(match[2]) };
}
const npmForm = ({ base, rc }) => (rc === null ? base : `${base}-rc.${rc}`);
const pythonForm = ({ base, rc }) => (rc === null ? base : `${base}rc${rc}`);

const trainNpm = npmVersion('sdk/package.json'); // e.g. 1.0.0-rc.5 or 1.0.0
const train = parseVersion(trainNpm);
if (!train || npmForm(train) !== trainNpm) {
  console.error(`sdk/package.json version ${trainNpm} is neither X.Y.Z nor X.Y.Z-rc.N; update this script for the new scheme.`);
  process.exit(1);
}
const stable = train.rc === null;
const trainPython = pythonForm(train); // e.g. 1.0.0rc5 or 1.0.0

for (const file of NPM_PACKAGES) {
  if (npmVersion(file) !== trainNpm) fail(`${file}: version ${npmVersion(file)}, the train is ${trainNpm}`);
}
for (const file of PYTHON_PACKAGES) {
  if (pythonVersion(file) !== trainPython) fail(`${file}: version ${pythonVersion(file)}, the train is ${trainPython}`);
}

// --- Last published version ---------------------------------------------------------------------
function listTags(pattern) {
  try {
    return execFileSync('git', ['tag', '--list', pattern], { cwd: root, encoding: 'utf8' }).split(/\r?\n/u).filter(Boolean);
  } catch {
    return [];
  }
}

let published; // the published version as { base, rc }, or undefined when it cannot be decided
let publishedNote = '';
if (listTags('v*').length === 0) {
  publishedNote = 'no git tags available: published claims may name the train or the release before it';
} else if (listTags(`v${trainNpm}`).length === 1) {
  published = train;
} else if (!stable) {
  published = { base: train.base, rc: train.rc - 1 };
} else {
  const rcs = listTags(`v${train.base}-rc.*`)
    .map((tag) => parseVersion(tag.slice(1)))
    .filter((version) => version && version.rc !== null)
    .map((version) => version.rc);
  if (rcs.length === 0) {
    publishedNote = `no v${train.base}-rc.N tag: published claims may name the train or any ${train.base} release candidate`;
  } else {
    published = { base: train.base, rc: Math.max(...rcs) };
  }
}

const sameVersion = (a, b) => a.base === b.base && a.rc === b.rc;
const describe = (version) => npmForm(version);

// --- Doc rules --------------------------------------------------------------------------------
// The criteria table's third column is the published version; the fourth is the target.
// Each rule: the files, a regex with ONE capture group holding a version in npm (`1.0.0-rc.5`, `1.0.0`)
// or PyPI (`1.0.0rc5`) form, and the kind. `line` rules only look at lines that match `when`.
// A version is followed by neither a word character, a dash nor `.digit`, so `1.0.0` never matches
// the start of `1.0.0rc5` or `1.0.0-rc.5`.
const END = '(?![\\w-]|\\.\\d)';
const NPM_VER = `(\\d+\\.\\d+\\.\\d+(?:-rc\\.\\d+)?)${END}`;
const PY_VER = `(\\d+\\.\\d+\\.\\d+(?:rc\\d+)?)${END}`;
const ANY_VER = `(\\d+\\.\\d+\\.\\d+(?:-rc\\.\\d+|rc\\d+)?)${END}`;
const INSTALL = stable ? 'published' : 'train';

const LIVE_DOCS = [
  'README.md', 'QUICKSTART.md', 'SECURITY.md', 'CONTRIBUTING.md',
  'sdk/README.md', 'sdk-python/README.md',
  'integrations/langchain/README.md', 'integrations/langchain-python/README.md', 'integrations/crewai/README.md',
  'integrations/semantic-kernel/README.md', 'integrations/microsoft-agent-framework/README.md', 'integrations/a2a/README.md',
  'integrations/mcp/README.md',
  'docs/RELEASE-1.0-CRITERIA.md', 'docs/INDEX.md',
  'AGENTS.md', 'site/llms.txt', 'site/skills/agent-did/SKILL.md'
].filter((file) => fs.existsSync(path.join(root, file)));

const RULES = [
  { kind: INSTALL, what: 'pinned PyPI install', regex: new RegExp(`agent-did(?:-[a-z]+)*(?:\\[[^\\]]*\\])?\\s*==\\s*${PY_VER}`, 'gu') },
  { kind: INSTALL, what: 'pinned npm package', regex: new RegExp(`@agentdid/[a-z]+(?:@|\`\\s+\`)${NPM_VER}`, 'gu') },
  // shields.io escapes a dash in the label as `--`: `status-1.0.0--rc.5-yellow`, `status-1.0.0-brightgreen`.
  { kind: 'train', what: 'status badge', regex: /status-(\d+\.\d+\.\d+(?:--rc\.\d+)?)-(?!-)/gu, unescape: true },
  { kind: 'train', what: 'release train line', when: /release train/iu, regex: new RegExp(`(?<![\\w.-])${NPM_VER}`, 'gu') },
  { kind: 'train', what: 'breaking changes line', regex: new RegExp(`breaking changes in \`${ANY_VER}`, 'gu') },
  { kind: 'train', what: '"the current one"', regex: new RegExp(`current one is \`${NPM_VER}`, 'gu') },
  { kind: 'train', what: 'criteria "declare"', regex: new RegExp(`packages declare \`${ANY_VER}`, 'gu') },
  { kind: 'train', what: 'criteria release tag', regex: new RegExp(`release tag is \`v${NPM_VER}`, 'gu') },
  { kind: 'train', what: 'SECURITY supported version', regex: new RegExp(`latest published \\(\`${ANY_VER}\``, 'gu') },
  { kind: 'train', what: 'SECURITY supported line', regex: /supported \(`(\d+\.\d+)\.x` line\)/gu, minor: true },
  // A tag (`v1.0.0`) or a target ("until `v1.0.0`") on the line is not the published version.
  { kind: 'published', what: '"Published" release line', when: /Published (?:pre)?release/u, regex: new RegExp(`(?<![\\w.-])${ANY_VER}`, 'gu') },
  { kind: 'published', what: '"the published" version', regex: new RegExp(`the published \`${NPM_VER}`, 'gu') },
  { kind: 'published', what: '"co-versioned" release', regex: new RegExp(`co-versioned \`${NPM_VER}`, 'gu') },
  { kind: 'published', what: 'criteria table (published column)', when: /^\|.*\((?:`next`, )?`latest`\)/u, regex: new RegExp(`^\\|[^|]*\\|[^|]*\\|\\s*${NPM_VER}`, 'gu') },
  { kind: 'published', what: 'criteria table (PyPI rows)', when: /^\|\s*`agent-did-[a-z-]+`/u, regex: new RegExp(`^\\|[^|]*\\|[^|]*\\|\\s*${PY_VER}`, 'gu') }
];

// Evidence entries record what a past run validated; they are history, not claims about the current train.
const HISTORICAL_LINE = /_Evidence:/u;

function checkClaim(file, lineNumber, rule, text) {
  if (rule.minor) {
    const trainMinor = train.base.split('.').slice(0, 2).join('.');
    if (!stable) return; // a release candidate states its supported version with the full RC form
    if (text !== trainMinor) fail(`${file}:${lineNumber}: ${rule.what} names ${text}.x, the manifests declare ${trainNpm}`);
    return;
  }
  const found = parseVersion(rule.unescape ? text.replace('--', '-') : text);
  if (!found) return;
  if (rule.kind === 'train') {
    if (!sameVersion(found, train)) fail(`${file}:${lineNumber}: ${rule.what} names ${describe(found)}, the manifests declare ${trainNpm}`);
    return;
  }
  if (published === undefined) {
    const before = stable ? found.base === train.base && found.rc !== null : found.base === train.base && found.rc === train.rc - 1;
    if (!sameVersion(found, train) && !before) fail(`${file}:${lineNumber}: ${rule.what} names ${describe(found)}, expected ${trainNpm} or the release before it`);
  } else if (!sameVersion(found, published)) {
    fail(`${file}:${lineNumber}: ${rule.what} names ${describe(found)}, the last published version is ${describe(published)}`);
  }
}

for (const file of LIVE_DOCS) {
  read(file).split(/\r?\n/u).forEach((line, index) => {
    if (HISTORICAL_LINE.test(line)) return;
    for (const rule of RULES) {
      if (rule.when && !rule.when.test(line)) continue;
      for (const match of line.matchAll(rule.regex)) checkClaim(file, index + 1, rule, match[1]);
    }
  });
}

// SECURITY.md must not advertise a pre-1.0 line as the supported one.
if (fs.existsSync(path.join(root, 'SECURITY.md'))) {
  read('SECURITY.md').split(/\r?\n/u).forEach((line, index) => {
    if (/(?:latest published|supported) \(`v?0\.\d+\.x` line\)/u.test(line)) {
      fail(`SECURITY.md:${index + 1}: names a 0.x line as supported, the train is ${trainNpm}`);
    }
  });
}

// --- Report -----------------------------------------------------------------------------------
if (errors.length > 0) {
  console.error(`Version consistency check failed (train ${trainNpm} / ${trainPython}):`);
  for (const error of errors) console.error(`  - ${error}`);
  process.exit(1);
}
console.log(`Version consistency OK: train ${trainNpm} / ${trainPython}, ${NPM_PACKAGES.length + PYTHON_PACKAGES.length} manifests, ${LIVE_DOCS.length} docs.`);
if (published) console.log(`Published claims checked against ${describe(published)}.`);
if (publishedNote) console.log(`Note: ${publishedNote}.`);
