import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as lock from '../src/scanner/lockfiles.js';
import { projectPackages } from '../src/scanner/project.js';

const show = (list) => list.map((p) => `${p.name}@${p.version}${p.claims ? ` not ${p.claims}` : ''}${p.direct ? ' direct' : ''}${p.resolved?.startsWith('https://registry.npmjs.org/') || !p.resolved ? '' : ` from ${p.resolved}`}`);
const direct = new Set(['a']);

test('pnpm: every version of the format, with scopes, peers and other sources', () => {
  assert.deepEqual(show(lock.fromPnpm(`lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      a: { specifier: ^1.0.0, version: 1.0.0 }
packages:

  a@1.0.0:
    resolution: {integrity: sha512-aaaa==}
    engines: {node: '>=18'}

  '@s/b@2.0.0':
    resolution: {integrity: sha512-bbbb==}

  c@https://codeload.github.com/x/c/tar.gz/abc:
    resolution: {tarball: https://codeload.github.com/x/c/tar.gz/abc}
    version: 3.0.0

snapshots:

  a@1.0.0:
    dependencies:
      '@s/b': 2.0.0
`, direct)), ['a@1.0.0 direct', '@s/b@2.0.0', 'c@3.0.0 from https://codeload.github.com/x/c/tar.gz/abc']);
  assert.deepEqual(show(lock.fromPnpm("lockfileVersion: '6.0'\npackages:\n\n  /a@1.0.0(react@18.0.0):\n    resolution: {integrity: sha512-a}\n\n  /@s/b@2.0.0:\n    resolution: {integrity: sha512-b}\n", direct)), ['a@1.0.0 direct', '@s/b@2.0.0']);
  assert.deepEqual(show(lock.fromPnpm('lockfileVersion: 5.4\npackages:\n\n  /a/1.0.0_react@18.0.0:\n    resolution: {integrity: sha512-a}\n\n  /@s/b/2.0.0:\n    resolution: {integrity: sha512-b}\n', direct)), ['a@1.0.0 direct', '@s/b@2.0.0']);
  assert.equal(lock.fromPnpm('---\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: x}\n\n---\npackages:\n\n  b@1.0.0:\n    resolution: {integrity: x}\n', direct).length, 2);
});

test('yarn 1: aliases, shared entries, and an address that belongs to another package', () => {
  const entry = (head, version, url) => `${head}:\n  version "${version}"\n  resolved "${url}"\n  integrity sha512-x\n\n`;
  assert.deepEqual(show(lock.fromYarn(`# yarn lockfile v1\n\n\n${entry('a@^1.0.0, a@^1.0.1', '1.0.1', 'https://registry.yarnpkg.com/a/-/a-1.0.1.tgz#abc')}${entry('"@s/b@^2.0.0"', '2.0.0', 'https://registry.yarnpkg.com/@s/b/-/b-2.0.0.tgz#abc')}${entry('"c@npm:d@1"', '1.0.0', 'https://registry.yarnpkg.com/d/-/d-1.0.0.tgz#abc')}${entry('e@^1.0.0', '1.0.0', 'https://registry.yarnpkg.com/evil/-/evil-1.0.0.tgz#abc')}${entry('"f@git+https://x.example/f.git"', '1.0.0', 'git+https://x.example/f.git#abc')}`, direct)),
    ['a@1.0.1 direct', '@s/b@2.0.0', 'd@1.0.0', 'evil@1.0.0 not e@1.0.0', 'f@1.0.0 from git+https://x.example/f.git#abc']);
});

test('newer yarn: workspaces are left out, patches count as the package they change', () => {
  assert.deepEqual(show(lock.fromYarn(`__metadata:
  version: 8

"a@npm:^1.0.0, a@npm:^1.0.1":
  version: 1.0.1
  resolution: "a@npm:1.0.1"
  checksum: 10/abc

"c@npm:d@^1":
  version: 1.0.0
  resolution: "d@npm:1.0.0"

"a@patch:a@npm%3A1.0.1#~/x.patch":
  version: 1.0.1
  resolution: "a@patch:a@npm%3A1.0.1#~/x.patch::version=1.0.1"

"g@https://github.com/x/g.git":
  version: 1.0.0
  resolution: "g@https://github.com/x/g.git#commit=abc"

"web@workspace:.":
  version: 0.0.0-use.local
  resolution: "web@workspace:."
`, direct)), ['a@1.0.1 direct', 'd@1.0.0', 'a@1.0.1 direct', 'g@1.0.0 from https://github.com/x/g.git#commit=abc']);
});

test('bun: commas after the last item, workspaces and other registries', () => {
  assert.deepEqual(show(lock.fromBun(`{
  "lockfileVersion": 1,
  "packages": {
    "a": ["a@1.0.0", "", { "bin": { "a": "x,}" } }, "sha512-x"],
    "a/@s/b": ["@s/b@2.0.0", "https://r.example/b.tgz", {}, "sha512-x"],
    "web": ["web@workspace:web"],
    "g": ["g@github:x/g#abc", {}, "x-g-abc"],
  },
}`, direct)), ['a@1.0.0 direct', '@s/b@2.0.0 from https://r.example/b.tgz', 'g@github:x/g#abc from github:x/g#abc']);
});

test('Python lock files: names are spelled one way, and other sources are reported', () => {
  const r = lock.fromPythonLock(`version = 1

[[package]]
name = "My.App"
version = "0.1"
source = { editable = "." }

[[package]]
name = "Typing_Extensions"
version = "4.0.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "forked"
version = "1.0"

[package.source]
type = "git"
url = "https://github.com/x/forked"
`);
  assert.deepEqual(show(r.packages), ['typing-extensions@4.0.0']);
  assert.deepEqual(r.outside, ['forked']);
  assert.deepEqual(show(lock.fromPipfile('{"default":{"A":{"version":"==1.0"},"b":{"git":"https://x.example"}},"develop":{"c":{"version":"==2.0"}}}').packages), ['c@2.0', 'a@1.0']);
});

test('requirement files', () => {
  const r = lock.fromRequirements(`# comment
flask==3.1.0 \\
    --hash=sha256:abc
Requests[socks]>=2,<3 ; python_version > "3.8"  # why
-r more.txt
-c limits.txt
-e .
--index-url https://p.example/simple
git+https://github.com/x/y
`);
  assert.deepEqual(r.requirements.map((q) => q.name + q.range), ['flask==3.1.0', 'requests>=2,<3']);
  assert.deepEqual(r.includes, ['more.txt']);
  assert.deepEqual(r.outside, ['--index-url https://p.example/simple', 'git+https://github.com/x/y']);
});

test('pyproject.toml: the standard form and the one of Poetry', () => {
  const names = (text) => lock.fromPyproject(text).map((q) => q.name + q.range);
  assert.deepEqual(names('[project]\nname = "x"\ndependencies = [\n  "flask>=3", # web\n  "requests[socks]",\n]\n[project.optional-dependencies]\ndev = ["pytest"]\n'), ['flask>=3', 'requests', 'pytest']);
  assert.deepEqual(names('[tool.poetry.dependencies]\npython = "^3.9"\nflask = "^3"\n[tool.poetry.group.dev.dependencies]\npytest = "*"\n'), ['flask', 'pytest']);
});

test('a project: all its lock files are read, and a broken one is reported', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'mantrap-project-'));
  writeFileSync(join(dir, 'package.json'), '{"dependencies":{"a":"1"}}');
  writeFileSync(join(dir, 'yarn.lock'), 'a@1:\n  version "1.0.0"\n  resolved "https://registry.yarnpkg.com/a/-/a-1.0.0.tgz"\n  integrity sha512-x\n');
  writeFileSync(join(dir, 'pnpm-lock.yaml'), 'packages:\n\n  a@1.0.0:\n    resolution: {integrity: sha512-x}\n');
  writeFileSync(join(dir, 'poetry.lock'), '[[package]]\nname = "flask"\nversion = "3.1.0"\n');
  assert.deepEqual(show((await projectPackages(dir)).packages), ['a@1.0.0 direct', 'flask@3.1.0']);
  assert.deepEqual(show((await projectPackages(dir, 'npm')).packages), ['a@1.0.0 direct']);
  writeFileSync(join(dir, 'bun.lock'), '{');
  assert.match((await projectPackages(dir, 'npm')).problems[0], /^bun\.lock could not be read/);
});

test('hostile lock files are read quickly', () => {
  for (const part of ['a@1:\n', '  a@1:\n', '[[package]]\n', '"', 'packages:\n', ' ', 'dependencies = [', '\\"', ',']) {
    const text = `packages:\n${part.repeat(300_000 / part.length)}`;
    for (const read of [lock.fromPnpm, lock.fromYarn, lock.fromBun, lock.fromPythonLock, lock.fromRequirements, lock.fromPyproject]) {
      const start = Date.now();
      try { read(text, direct); } catch { /* a refusal is fine */ }
      assert.ok(Date.now() - start < 1500, `${read.name} took ${Date.now() - start} ms on ${JSON.stringify(part)}`);
    }
  }
});
