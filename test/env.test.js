import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadEnv } from '../src/shared/env.js';

const file = join(mkdtempSync(join(tmpdir(), 'ig-env-')), '.env');
test('.env: loads the key, ignores other settings, and never overrides', () => {
  writeFileSync(file, 'export TYPESAFE_API_KEY="abc"\nTYPESAFE_BASE_URL=https://elsewhere.example\nPATH=/x\n');
  const env = {};
  assert.deepEqual(loadEnv(file, env), ['TYPESAFE_API_KEY']);
  assert.deepEqual(env, { TYPESAFE_API_KEY: 'abc' });
  const set = { TYPESAFE_API_KEY: 'mine' };
  loadEnv(file, set);
  assert.equal(set.TYPESAFE_API_KEY, 'mine');
  assert.deepEqual(loadEnv(join(file, 'missing'), {}), []);
});
