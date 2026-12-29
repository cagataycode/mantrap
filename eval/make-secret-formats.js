// Turns the Gitleaks rules into src/guard/secret-formats.js. Run it again to pick up new Gitleaks rules, then review the diff.
//   node eval/make-secret-formats.js <gitleaks clone> > src/guard/secret-formats.js
import { readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { join } from 'node:path';

const clone = process.argv[2];
const commit = execFileSync('git', ['-C', clone, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
if (!readFileSync(join(clone, 'LICENSE'), 'utf8').startsWith('MIT License')) throw new Error('the Gitleaks license changed: check it before copying');

// Rules left out, and why.
const SKIP = {
  'already in src/shared/text.js': ['anthropic-admin-api-key', 'anthropic-api-key', 'gcp-api-key', 'github-app-token', 'github-fine-grained-pat', 'github-oauth', 'github-pat', 'github-refresh-token', 'npm-access-token', 'openai-api-key', 'private-key'],
  'covered by the general rules in secrets.js': ['curl-auth-header', 'curl-auth-user', 'generic-api-key', 'hashicorp-tf-password', 'kubernetes-secret-yaml', 'nuget-config-password'],
  'needs a file path': ['pkcs12-file', 'freemius-secret-key'],
  'meant to be public': ['flutterwave-public-key', 'lob-pub-api-key', 'mailgun-pub-key', 'mapbox-api-token', 'new-relic-browser-api-token'],
  'an account ID, not a secret': ['adobe-client-id', 'asana-client-id', 'bitbucket-client-id', 'discord-client-id', 'linkedin-client-id', 'looker-client-id', 'messagebird-client-id', 'new-relic-user-api-id', 'plaid-client-id', 'sendbird-access-id', 'sumologic-access-id'],
  'too loose, matched ordinary code in our tests': ['dropbox-api-token', 'etsy-access-token', 'linkedin-client-secret'],
  'same pattern as another rule': ['bittrex-secret-key'],
};
const skipped = new Set(Object.values(SKIP).flat());

// Patterns written by hand, because part of the original is noisy.
const REPLACE = {
  'atlassian-api-token': String.raw`\b(ATATT3[A-Za-z0-9_\-=]{186})`,
  'grafana-cloud-api-token': String.raw`\b(glc_[A-Za-z0-9+/]{32,400}={0,3})(?!\w)`, // the original ignores case, which also takes C function names
  'infracost-api-token': String.raw`(?<!\.)\b(ico-[a-zA-Z0-9]{32})(?!\w)`, // not a hashed .ico file
  'jwt': String.raw`\b(ey[a-zA-Z0-9]{17,}\.ey[a-zA-Z0-9\/\\_-]{17,}\.[a-zA-Z0-9\/\\_-]{10,}={0,2})`, // the original also takes unsigned ones
  'sourcegraph-access-token': String.raw`\b(sgp_(?:(?:[a-fA-F0-9]{16}|local)_)?[a-fA-F0-9]{40})`, // the original also takes any 40 hex digits
  'square-access-token': String.raw`\b(sq0atp-[\w-]{22,60}|EAAA[\w-]{60})(?!\w)`, // the original also takes shorter runs, which turn up in map data
  'vault-service-token': String.raw`\b(hvs\.[\w-]{90,120})`, // the original also takes "s." and 24 letters
};

// The parts that most Gitleaks rules share.
const AFTER = String.raw`(?:[\x60'"\s;]|\\[nr]|$)`; // too strict for "token," or <b>token</b>, so END replaces it
const END = String.raw`(?!\w)`;
const BEFORE = String.raw`[\w.-]{0,50}?`;
const ASSIGN = String.raw`(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}`;

/** Go writes (?i) anywhere in a pattern; Node 20 can't. Spell both cases out from that point to the end of the group. */
function spellCases(src) {
  const both = (c) => (/[a-z]/i.test(c) ? c.toLowerCase() + c.toUpperCase() : c);
  const stack = [];
  let i = 0, fold = false, out = '';
  while (i < src.length) {
    const flag = /^\(\?(-?)i(:|\))/.exec(src.slice(i));
    if (flag) {
      if (flag[2] === ':') { stack.push(fold); out += '(?:'; }
      fold = !flag[1]; i += flag[0].length; continue;
    }
    const c = src[i];
    if (c === '\\') { const n = src[i + 1] === 'x' ? 4 : 2; out += src.slice(i, i + n); i += n; continue; }
    if (c === '[') {
      let j = i + 1;
      while (src[j] !== ']') j += src[j] === '\\' ? 2 : 1;
      let set = src.slice(i + 1, j);
      if (fold) {
        const more = [];
        for (const m of set.matchAll(/\\.|([a-z])-([a-z])|([A-Z])-([A-Z])|([a-z])/gi)) {
          if (m[1]) more.push(`${m[1].toUpperCase()}-${m[2].toUpperCase()}`); else if (m[3]) more.push(`${m[3].toLowerCase()}-${m[4].toLowerCase()}`); else if (m[5]) more.push(both(m[5]).replace(m[5], ''));
        }
        // New ranges go first, so that a dash at the end of the set stays a plain dash.
        const neg = set[0] === '^' ? '^' : '';
        set = neg + more.filter((x) => !set.includes(x)).join('') + set.slice(neg.length);
      }
      out += `[${set}]`; i = j + 1; continue;
    }
    if (c === '(') { stack.push(fold); const m = /^\((?:\?(?::|<\w+>))?/.exec(src.slice(i))[0]; out += m; i += m.length; continue; }
    if (c === ')') { fold = stack.pop(); out += c; i++; continue; }
    if (c === '{') { const j = src.indexOf('}', i); out += src.slice(i, j + 1); i = j + 1; continue; }
    const b = fold ? both(c) : c;
    out += b.length > 1 ? `[${b}]` : b; i++;
  }
  return out;
}

/** Go pattern to a JavaScript one, as [source, flags]. */
function convert(src) {
  src = src.replaceAll('[[:alnum:]]', '[A-Za-z0-9]').replace(/\(\?P<\w+>/g, '(?:').replaceAll('\\z', '$');
  if (/^\(\?i\)/.test(src) && !src.includes('(?-i')) return [src.replaceAll('(?i)', ''), 'gi'];
  return [spellCases(src), 'g'];
}

/** Only the first group may capture, and only when it holds the whole secret. */
const groups = (src, keep) => src.replace(/\\.|\[(?:\\.|[^\]])*\]|\((?!\?)/g, (m) => (m !== '(' ? m : keep-- > 0 ? '(' : '(?:'));

const literal = ([src, flags]) => new RegExp(src, flags).toString();
const short = (id) => id.replaceAll('-', ' ').replace(/\b(?:api|aws|jwt|pat|gcp|cicd|ptt|rrt|url|ca|ad|tf|oauth|scim)\b/g, (w) => w.toUpperCase()).replace('personnal', 'personal').replace('gitlab', 'GitLab').replace(' amazon', '').replace(/^./, (c) => c.toUpperCase());

const formats = [], named = [];
for (const block of readFileSync(join(clone, 'config/gitleaks.toml'), 'utf8').split(/^\[\[rules\]\]$/m).slice(1)) {
  const own = block.split(/^\[\[rules\.allowlists\]\]/m)[0];
  const id = /^id = "(.+)"$/m.exec(own)[1];
  if (skipped.delete(id)) continue;
  let src = REPLACE[id] ?? /^regex = '''([\s\S]+?)'''$/m.exec(own)[1];
  const inner = `${BEFORE}(?i:${BEFORE}`; // a few rules ignore case in the name only
  if (src.startsWith(inner)) src = src.slice(inner.length).replace(`[\\s'"]{0,3})(?:=`, `[\\s'"]{0,3}(?:=`);
  const keywords = [...(/^keywords = \[([\s\S]*?)\]/m.exec(own)?.[1] ?? '').matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((m) => m[1]);
  const entropy = Number(/^entropy = ([\d.]+)$/m.exec(own)?.[1] ?? 0);
  if (!keywords.length) throw new Error(`${id} has no keyword`);
  const head = JSON.stringify([short(id), keywords, entropy]).slice(1, -1).replaceAll('"', "'").replaceAll(',', ', ');
  const at = src.indexOf(ASSIGN);
  if (at !== -1 && !src.slice(0, at).includes('(?-i:')) {
    const name = src.slice(0, at).replaceAll(BEFORE, '').replace(/^\(\?i\)|\(\?i:/g, '');
    const [value] = convert((src.startsWith('(?i)') ? '(?i)' : '') + groups(src.slice(at + ASSIGN.length).replace(AFTER, ''), 1));
    const words = groups(name, 0).replace(/^\(\?:(.*)\)$/, '$1').replaceAll(',|', '|');
    named.push(`  [${head}, /${words}/, ${literal([value.replace(/^\((.*)\)$/, '$1'), ''])}],`);
  } else formats.push(`  [${head}, ${literal(convert(groups(src.replace(BEFORE, '').replace(AFTER, END), id === 'microsoft-teams-webhook' ? 0 : 1)))}],`);
}
if (skipped.size) throw new Error(`no longer in Gitleaks: ${[...skipped].join(', ')}`);

console.log(`// Secret formats from Gitleaks (https://github.com/gitleaks/gitleaks), commit ${commit.slice(0, 12)}.
// Copyright (c) 2019 Zachary Rice, MIT License: see THIRD_PARTY_LICENSES.md.
// Made by eval/make-secret-formats.js, which also lists the rules left out. Change that script, not this file.

// Tokens with a shape of their own: [name, words to look for first, lowest randomness, pattern].
// When the pattern has a group, the group is the secret.
export const FORMATS = [
${formats.join('\n')}
];

// Tokens known only by the service named before them: [name, words, lowest randomness, service, token]. Case is ignored.
export const NAMED = [
${named.join('\n')}
];`);
