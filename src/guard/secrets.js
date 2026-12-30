// Finds passwords and keys, known by their format or by the name next to them, and files that hold secrets.
import { CREDENTIAL_PATHS, SECRETS } from '../shared/text.js';
import { FORMATS, NAMED } from './secret-formats.js';
import { sqlValues } from './sql-values.js';

// Files a project keeps its secrets in. Templates such as .env.example are fine to read.
export const SECRET_FILE = /(?:^|[\/\\:])(?:\.env(?:rc|\*)?|\.env\.(?!(?:example|sample|template|dist|defaults?|schema|test|ci)\b)[\w.*-]+|\.?secrets?\.(?:ya?ml|json|toml|env|ini)|credentials(?:\.(?:json|csv|ya?ml))?|service[-_]?account[\w-]*\.json|[\w.-]*(?:key|priv)[\w.-]*\.pem|(?:private|server|tls|ssl)[\w.-]*\.key)$/i;

/** Reading these shows a key or password. The settings of ssh hold only names and addresses. */
export const signInFile = (path) => (CREDENTIAL_PATHS.test(path) && !/\.ssh[\\/]+config$/.test(path)) || /\/(?:gh\/hosts\.yml|\.pgpass|\.pypirc)$/.test(path) || (/^(?:~|\$HOME|\/(?:home|Users|root))\/.*[?*[]/.test(path) && HOME_FILES.some(couldBe(path.replace(/^(?:~|\$HOME|\/root|\/(?:home|Users)\/[^/]+)\//, ''))));
const HOME_FILES = ['.ssh/id_rsa', '.ssh/id_ed25519', '.aws/credentials', '.netrc', '.npmrc', '.git-credentials', '.docker/config.json', '.kube/config', '.config/gh/hosts.yml'];

/** Can a file pattern such as .e* or .s?h/id_* mean this file? As in a shell, a star at the start leaves out names that begin with a dot. */
export function couldBe(pattern) {
  if (!/[?*[]/.test(pattern) || pattern.length > 200) return () => false;
  const part = (p) => (/^[?*[]/.test(p) ? '(?!\\.)' : '') + p.replace(/\*+/g, '*').replace(/[.+^${}()|\\]/g, '\\$&').replace(/\*/g, '[^/]*').replace(/\?/g, '[^/]').replace(/\[(?![^\]]+\])/g, '\\[');
  try { const re = new RegExp(`^${pattern.split('/').map(part).join('/')}$`); return (name) => re.test(name); } catch { return () => false; }
}

// A service name, then an equals sign or similar, then a token. Same shape as in Gitleaks.
const ASSIGN = String.raw`[ \t\w.-]{0,20}[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}`;
const KNOWN = [
  ...SECRETS.map(([kind, re]) => ({ kind, re, check: kind === 'private key' ? /[A-Za-z0-9+/]{24}/ : null })), // code that only names a key's first line is fine
  ...FORMATS.map(([kind, words, random, re]) => ({ kind, words, random, re })),
  ...NAMED.map(([kind, words, random, name, token]) => ({ kind, words, random, check: /\d/, re: new RegExp(`(?:${name.source})${ASSIGN}(${token.source})(?![\\w-])`, 'gi') })),
  { kind: 'private key', words: ['ls0tls1crudjti'], re: /LS0tLS1CRUdJTi(?:BQUklWQVRF|BSU0EgUFJJVkFURS|BFQyBQUklWQVRF|BPUEVOU1NIIFBSSVZBVE)[A-Za-z0-9+/]{40,}={0,2}/g }, // base64 of -----BEGIN ... PRIVATE KEY
];

// Lengths are limited so that a huge or hostile text can't stall the guard.
const NAME = String.raw`(?<!badge\.svg\?)(?<!(?:\w|-){40})[\w-]{0,40}?(?:secret|token|passw(?:or)?d|passwd|pwd|_pass|api[_-]?key|(?:access|private|signing|admin|auth|encryption)[_-]?key|credential|authorization|service[_-]auth|cookie)[\w-]{0,40}`;
const VALUE = String.raw`(?<value>[^\s"'${'`'},;<>(){}\[\]\\]{10,500})`;
const LIKELY = [
  new RegExp(String.raw`(?<name>${NAME})\\?["']?(?::?\s{1,5}string)?\s{0,20}(?::{1,3}=|[?.]=|=>|[:=])\s{0,20}(?:[|>][+-]?\s{1,80})?[brf]?\\?["'${'`'}]?(?:(?:Bearer|Basic|Token)\s+)?${VALUE}`, 'gi'),
  new RegExp(String.raw`\b(?:name|key)["']?\s{0,20}[:=]\s{0,20}["']?(?<name>${NAME})["']?\s{0,80},?\s{0,80}["']?value["']?\s{0,20}[:=]\s{0,20}["']?${VALUE}`, 'gi'), // Kubernetes, ECS, .NET
  new RegExp(String.raw`\(\s{0,20}["'](?<name>${NAME})["']\s{0,20},\s{0,20}["'](?:(?:Bearer|Basic|Token)\s+)?${VALUE}["']`, 'gi'), // set("password", "...")
  new RegExp(String.raw`<(?<name>${NAME})>\s{0,80}${VALUE}\s{0,80}</`, 'gi'), // XML
  new RegExp(String.raw`(?:\s-u|--user)[=\s]{0,5}["']?[\w.@-]{1,80}:${VALUE}`, 'g'), // curl
];
// Places that hold nothing but a password, so the value needs no digit.
const EXACT = [
  new RegExp(String.raw`<key>\s{0,20}(?<name>${NAME})\s{0,20}</key>\s{0,80}<string>\s{0,20}${VALUE}`, 'gi'), // Apple settings
  new RegExp(String.raw`<string\s{1,20}name="(?<name>${NAME})"[^<>]{0,80}>${VALUE}</string>`, 'gi'), // Android
  /\b(?:password|identified[ \t]{1,20}by)[ \t]{1,20}'(?<value>[^\s'\\]{8,500})'/gi, // SQL
  /\b[a-z][a-z0-9+.-]{0,20}:\/\/[^\s:@\/"']{0,80}:(?<value>[^\s@\/"'<>{}\[\]]{8,200})@(?!localhost\b|127\.0\.0\.1)/gi, // user:password@host
];
const FULL_NAME = new RegExp(`^${NAME}$`, 'i');
const NOT_A_SECRET_NAME = /(?:[_-]?(?:id|name|path|file|url|uri|type|version|length|count|limit|expiry|ttl|field|header|regex|pattern|arn)|Id|Name|Path|File|Url|Type)$/;
const PLACEHOLDER = /example|placeholder|your|change|dummy|fake|test|mock|sample|fixture|redacted|removed|insert|replace|xxx|\*\*|\.\.\.|…|^\$|\$\{|\$\(|^%|process\.env|os\.environ/i;
const MADE_UP = /example|placeholder|your[-_]|x{4}|0{6}|123456789|abcdefgh/i; // known formats often hold the word "test", so this list is shorter
// Code, versions, dates and cloud resource names, which often follow a word such as "token".
const NOT_A_VALUE = /^(?:[.~]?\/|https?:|npm:|arn:|[=!^]|[~v]?\d+\.\d+\.\d+|\d{4}-\d\d-\d\dT|[a-z]{2}-[a-z]+-\d\b)|&&|\|\||\?\?|\?\.|===/;
const CODE_WORDS = /(?:big)?u?int\d+|float\d+|base(?:32|58|64)|sha[-_]?\d+|md5|oauth_?\d|utf[-_]?\d+|pkcs\d+|ed25519|secp?\d+k\d|p256|sdkv\d/gi;
const WORD_PASSWORD = /^(?:[a-z]+[-_])*[a-z]*(?:pass(?:word|wd)?|secret|token|true|false|null)(?:[-_][a-z]+)*$/i; // "somepassword" in a guide

/** Is this a name from the code, such as options.password2 or createOauth2Client? Those are made of words, random tokens are not. */
function isCode(value) {
  const name = value.split('=')[0];
  if (!/^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+[;.:]?$|^[A-Za-z_$]+\d{1,6}[A-Z][a-z][A-Za-z_$]*;?$/.test(name)) return false;
  return (name.match(/[A-Z]?[a-z]+|[A-Z]+(?![a-z])/g) ?? []).length <= name.length / (name.includes('.') ? 3 : 4);
}

// Forms too loose for a warning. They only decide what is removed before text is sent or logged.
const QUOTED = String.raw`(?<value>"[^"\n]{1,200}"|'[^'\n]{1,200}'|[^\s"'${'`'}|;&<>-][^\s"'${'`'}|;&<>]{0,200})`;
const LOOSE = [
  // "the password for staging is ...", "| token | ... |", "**Password:** ...", "password%3D..."
  new RegExp(String.raw`(?:passw(?:or)?d|passwd|passphrase|passcode|pwd|pass|secret|token|credentials?|key|auth|signature|sig|cookie|session)[\w-]{0,20}(?:(?:[ \t]{1,3}[a-z]{1,12}){0,4}[ \t]{1,3}(?:is|was)\b)?(?:[\s:=|*"'${'`'}>,(]|%3[ad]|%2[02]|&quot;|&#34;|</?[a-z]{1,10}>|[\u200b-\u200d\u2060]){1,12}(?=(?<value>[^\s"'${'`'}|*<>,;&()\[\]]{8,500}))`, 'gi'),
  /(?:passw(?:or)?d|passwd|passphrase|pwd|secret|token)[\w-]{0,20}\s{0,3}[=:]\s{0,3}["']?(?=(?<value>[^\s"'`]{8,200}))/gi, // with any punctuation in it
  /:\/\/(?=(?<value>[^\s:@\/"'<>]{12,300})@)/g, // https://token@host
];
const PASSWORD_OPTIONS = [ // here any value counts, also a plain word
  new RegExp(String.raw`(?<![\w-])--?(?:[\w-]{0,30}-)?pass(?:word|wd|phrase)?(?:=|\s{1,5})${QUOTED}`, 'gi'),
  new RegExp(String.raw`\b(?:mysql\w{0,20}|mariadb[\w-]{0,20}|sshpass|login)\b[^\n|;&]{0,200}?\s-p\s{0,5}${QUOTED}`, 'g'),
  new RegExp(String.raw`\bredis-cli\b[^\n|;&]{0,200}?\s-a\s{0,5}${QUOTED}`, 'g'),
];

const varied = (s) => new Set(s).size >= 8;
/** The word "test" inside a long random value is no excuse. */
const longAndRandom = (s) => /^[\w+\/=-]{24,}$/.test(s) && (s.match(/\d/g) ?? []).length >= 4 && /[a-z]/.test(s) && /[A-Z]/.test(s) && randomness(s) > 3.8 && !MADE_UP.test(s) && !isCode(s) && !/[a-z]{6}/.test(s.replace(/test|fake|mock|dummy|sample|fixture|your|change|insert|replace/gi, ''));
function secretLike(value, name = '', exact = false, loose = false) {
  if (NOT_A_SECRET_NAME.test(name) || ((loose ? MADE_UP : PLACEHOLDER).test(value) && !longAndRandom(value)) || NOT_A_VALUE.test(value)) return false;
  if (exact) return new Set(value).size >= 6 && !/[<>]/.test(value) && !WORD_PASSWORD.test(value);
  return /[a-z]/i.test(value) && /\d/.test(value.replace(CODE_WORDS, '')) && varied(value);
}

/** Shannon entropy in bits per character: 0 for "aaaa", about 4 for a random token. */
function randomness(s) {
  const seen = new Map();
  for (const c of s) seen.set(c, (seen.get(c) ?? 0) + 1);
  let sum = 0;
  for (const n of seen.values()) sum -= (n / s.length) * Math.log2(n / s.length);
  return sum;
}

// One pass for all the words that Gitleaks looks for first. It saves running 180 patterns on a text that holds none of them.
const WORDS = [...new Set(KNOWN.flatMap((k) => k.words ?? []))].sort((a, b) => b.length - a.length);
const ANY_WORD = new RegExp(`(?=(${WORDS.map((w) => w.replace(/[.|]/g, '\\$&')).join('|')}))`, 'g');
function wordsIn(lower) {
  const seen = new Set();
  for (const m of lower.matchAll(ANY_WORD)) seen.add(m[1]);
  const longest = [...seen];
  for (const w of WORDS) if (longest.some((x) => x.startsWith(w))) seen.add(w); // "sk" where "sk_live" was seen
  return seen;
}

/** Secrets in a text as written: [{start, end, kind}], where kind is null for one known only by its name. */
function search(text, loose) {
  const found = [], lower = text.toLowerCase(), seen = wordsIn(lower);
  for (const { kind, words, random = 0, check, re } of KNOWN) {
    if (words && !words.some((w) => seen.has(w))) continue;
    for (const m of text.matchAll(re)) {
      const secret = m[1] ?? m[0];
      if (words && (randomness(secret) <= random || MADE_UP.test(secret))) continue;
      if (check && !check.test(secret)) continue;
      const start = m.index + m[0].lastIndexOf(secret);
      found.push({ start, end: start + secret.length, kind });
    }
  }
  const likely = (re, exact, loose = false) => {
    for (const m of text.matchAll(re)) {
      const { name, value } = m.groups;
      if (!secretLike(value, name, exact, loose)) continue;
      const start = m.index + (loose ? m[0].length : m[0].lastIndexOf(value));
      if (!exact && !/["'`]/.test(text[start - 1] ?? '') && isCode(value)) continue;
      found.push({ start, end: start + value.length, kind: null });
    }
  };
  for (const re of LIKELY) likely(re, false);
  for (const re of EXACT) likely(re, true);
  if (loose) {
    for (const re of LOOSE) likely(re, false, true); // these only look ahead at the value, so that it can be a name too
    for (const re of PASSWORD_OPTIONS) {
      for (const m of text.matchAll(re)) if (!/^["']?(?:\$|\[)/.test(m.groups.value)) found.push({ start: m.index + m[0].length - m.groups.value.length, end: m.index + m[0].length, kind: null });
    }
  }
  if (lower.includes('insert')) {
    for (const { column, start, end } of sqlValues(text)) {
      if (FULL_NAME.test(column) && end - start >= 8 && !/\s/.test(text.slice(start, end)) && secretLike(text.slice(start, end), column, true)) found.push({ start, end, kind: null });
    }
  }
  return found;
}

/** Undo one layer of JSON-style escapes. `at` turns a position in the new text into one in the old. */
function unescaped(text) {
  const parts = [], outs = [], ins = [];
  let last = 0, size = 0;
  for (const m of text.matchAll(/\\(?:u[0-9a-fA-F]{4}|["'\\\/nrt])/g)) {
    const c = m[0][1];
    const plain = c === 'u' ? String.fromCharCode(parseInt(m[0].slice(2), 16)) : { n: '\n', r: '\r', t: '\t' }[c] ?? c;
    parts.push(text.slice(last, m.index), plain);
    size += m.index - last + 1; last = m.index + m[0].length;
    outs.push(size); ins.push(last);
  }
  if (!parts.length) return null;
  parts.push(text.slice(last));
  const at = (i) => {
    let lo = 0, hi = outs.length; // the number of escapes that end at or before i
    while (lo < hi) { const mid = (lo + hi) >> 1; if (outs[mid] <= i) lo = mid + 1; else hi = mid; }
    return lo ? ins[lo - 1] + (i - outs[lo - 1]) : i;
  };
  return { text: parts.join(''), at };
}

/** Every secret in a text, also inside JSON strings, as [{start, end, kind}] with no overlaps. */
function find(text, loose = false) {
  const all = search(text, loose);
  let layer = text, back = (i) => i;
  for (let depth = 0; depth < 2; depth++) { // JSON can hold JSON
    const u = unescaped(layer);
    if (!u) break;
    const outer = back;
    back = (i) => outer(u.at(i));
    layer = u.text;
    for (const f of search(layer, loose)) all.push({ start: back(f.start), end: back(f.end - 1) + 1, kind: f.kind });
  }
  all.sort((a, b) => a.start - b.start || b.end - a.end);
  const out = [];
  for (const f of all) {
    const prev = out.at(-1);
    if (prev && f.start < prev.end) { prev.end = Math.max(prev.end, f.end); prev.kind ??= f.kind; } else out.push({ ...f });
  }
  return out;
}

/** Kinds of secret in a text. One that is only named and shaped like a secret counts when no known format is found. */
export function secretsIn(text) {
  const found = find(text);
  const kinds = [...new Set(found.map((f) => f.kind).filter(Boolean))];
  return kinds.length || !found.length ? kinds : ['a likely password or key'];
}

/** Removes everything secretsIn finds, and looser forms, for text that leaves this machine or is written to the log. */
export function redactAll(text) {
  for (let i = 0; i < 3; i++) { // a cut can bring a second secret to light
    const found = find(text, true);
    if (!found.length) break;
    const values = new Set();
    let out = '', last = 0;
    for (const { start: from, end, kind } of found) {
      if (end <= last) continue;
      const start = Math.max(from, last);
      let stop = end;
      while (kind && /[\w-]/.test(text[stop] ?? '')) stop++; // the rest of a longer token
      if (values.size < 200 && stop - start >= 8) values.add(text.slice(start, stop));
      out += `${text.slice(last, start)}[${kind ?? 'secret'} removed]`;
      last = stop;
    }
    text = out + text.slice(last);
    for (const v of values) text = text.replaceAll(v, '[secret removed]'); // the same secret again, without its name
  }
  return text;
}
