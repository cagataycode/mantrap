// docs/rules.md is written by hand. These tests fail when it no longer matches the rules.
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
process.env.MANTRAP_HOME = mkdtempSync(join(tmpdir(), 'ig-test-'));
const { shellFindings } = await import('../src/guard/command-rules.js');

const read = (path) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');
const RULES = [
  ...['after', 'before', 'code-rules', 'command-rules', 'connected-tools', 'install-check', 'page-check', 'planted', 'sql-rules', 'system-rules', 'takeovers', 'theft-rules', 'tool-rules', 'written-commands'].map((f) => `src/guard/${f}.js`),
  ...['history-rules', 'package-rules', 'patterns', 'python-patterns', 'python-rules', 'scan'].map((f) => `src/scanner/${f}.js`),
  'src/shared/text.js',
];
const code = RULES.map(read).join('\n');

// Texts in those files that look like a message but don't name a rule.
const NOT_RULES = new Set([
  '…, in disguised text', 'the command "…"', 'a …', 'for coding assistants', 'and … more', 'the packages this project needs', // parts of a message
  'build file (…)', 'npm token', 'private key', 'node other.js', 'contains invisible', 'return this', 'the npm registry',
  'only the first … of … packages were scanned', "npm's malware list could not be reached", '… comes from outside …, so it was not scanned', // problems with a whole scan
  'no reason given', 'it is long, so Jev read only … of … parts', // why Jev did not read a whole page
]);

/** Texts in the code that read like a message, with "…" for each part that changes. */
function messages(source) {
  const found = new Set();
  for (const [, quote, text] of source.matchAll(/(?<=[[(,:?] ?|return )(?=(['"`])((?:(?!\1)[^\\\n]|\\.)+)\1\s*[,)\]:};])/g)) {
    const message = text.replace(/\\(['"`])/g, '$1').replace(/\$\{[^{}]*\}/g, '…');
    if (/^[a-z…][\w ,.'"@;:()/…-]+$/.test(message) && /[a-z] \S*[a-z…]/.test(message)) found.add(message);
  }
  return found;
}

const page = read('docs/rules.md');
const section = (title) => page.split(`\n## ${title}\n`)[1].split('\n## ')[0];
/** Table rows under "Mantrap says": [message, ...other cells]. */
function rows(text) {
  return text.split('\n\n').filter((part) => part.startsWith('| Mantrap says')).flatMap((table) => table.trim().split('\n').slice(2))
    .map((row) => row.slice(2, -2).split(/(?<!\\)\|/).map((cell) => cell.trim().replaceAll('\\|', '|')))
    .filter(([message]) => !message.startsWith('**')); // a heading inside a table
}
const listed = new Set(rows(page).map(([message]) => message));

test('every message of a rule is on the page', () => {
  // "Unreadable" has a table of its own for its reasons.
  const known = (m) => listed.has(m) || listed.has(m.replace('code is deliberately unreadable: ', ''));
  assert.deepEqual([...messages(code)].filter((m) => !NOT_RULES.has(m) && !known(m)), []);
});

test('every message on the page is in the code', () => {
  const plain = code.replace(/\\(['"`])/g, '$1');
  assert.deepEqual([...listed].filter((m) => !m.split('…').every((part) => plain.includes(part))), []);
});

const REFUSED = rows(section('Commands the guard refuses')), ASKED = rows(section('Commands the guard asks about'));

test('the example commands give the message next to them', () => {
  const wrong = [];
  for (const [level, table] of [['block', REFUSED], ['high', ASKED]]) {
    for (const [message, examples] of table) {
      for (const [, command] of examples.matchAll(/`([^`]+)`/g)) {
        const found = shellFindings(command, '/work/app');
        const same = (f) => f.level === level && f.message.replace(/\(.*\)$/, '(…)') === message;
        if (!found.some(same) || (level === 'high' && found.some((f) => f.level === 'block'))) wrong.push({ message, command, found: found.map((f) => `${f.level}: ${f.message}`) });
      }
    }
  }
  assert.deepEqual(wrong, []);
});

test('the page lists exactly the rules that refuse a command', () => {
  const refuses = new Set([...code.matchAll(/\bdeny\('[\w-]+', '((?:[^'\\]|\\.)+)'\)/g)].map((m) => m[1]));
  assert.deepEqual(REFUSED.map(([message]) => message).sort(), [...refuses].sort());
});
