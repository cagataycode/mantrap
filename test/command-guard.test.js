import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
process.env.INSTALLGATE_HOME = mkdtempSync(join(tmpdir(), 'ig-test-'));
const { shellFindings } = await import('../src/guard/command-rules.js');
const { installs } = await import('../src/guard/installs.js');
const { before } = await import('../src/guard/before.js');

test('installs are found behind options, workspaces and containers', () => {
  for (const c of ['pnpm -w add evil', 'pnpm add -w evil', 'yarn workspace web add evil', 'npm --location global i evil', 'npm -w web i evil', 'docker run --rm -v $PWD:/a node:20 npm i evil', "git commit -m \"$(cat <<'E'\ndon't\nE\n)\" && npm i evil"])
    assert.deepEqual(installs(c).map((i) => i.specs), [['evil']], c);
});

test('package names that xargs supplies can not be scanned, so the guard asks', async () => {
  const run = (command) => before({ session_id: 'x', tool_name: 'Bash', tool_input: { command }, cwd: '/work' }, { on: false, scan: async () => ({ report: { verdict: 'ok', packages: [], problems: [] } }) });
  assert.equal((await run('cat names | xargs npm i')).decision, 'ask');
  assert.equal((await run('cat dirs | xargs -I{} npm i --prefix {}')).decision, null);
});

test('settings files are recognised however the path is written', async () => {
  for (const file_path of ['/p/.claude/./settings.json', '.claude//settings.json', '/p/.claude/x/../settings.json'])
    assert.equal((await before({ session_id: 'x', tool_name: 'Write', tool_input: { file_path, content: '{}' }, cwd: '/p' }, { on: false })).decision, 'ask', file_path);
});

test('huge repeated input is read quickly', () => {
  for (const part of ['a/', '~/', '.ssh/', 'git -c a=b ', 'X=$(a) ', 'server.key', '$(cat <<a\n', "$(cat <<a\n'\na\n)", 'requests.get(os.environ ', "open('", 'X=$(a);$X ']) {
    for (const line of [part.repeat(300_000 / part.length), `python3 -c '${part.replaceAll("'", '"').repeat(300_000 / part.length)}'`, `curl -d ${part.repeat(300_000 / part.length)}`]) {
      const start = Date.now();
      shellFindings(line, '/work');
      assert.ok(Date.now() - start < 1500, `${part}: ${Date.now() - start} ms`);
    }
  }
});
