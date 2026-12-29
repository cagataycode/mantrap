// Finds secrets in formats we don't know by name, and files that hold secrets.
import { findSecrets, redact } from '../shared/text.js';

// Files a project keeps its secrets in. Templates such as .env.example are fine to read.
export const SECRET_FILE = /(?:^|[\/\\:])(?:\.env(?:rc|\*)?|\.env\.(?!(?:example|sample|template|dist|defaults?|schema|test|ci)\b)[\w.*-]+|\.?secrets?\.(?:ya?ml|json|toml|env|ini)|credentials(?:\.(?:json|csv|ya?ml))?|service[-_]?account[\w-]*\.json|[\w.-]*(?:key|priv)[\w.-]*\.pem|(?:private|server|tls|ssl)[\w.-]*\.key)$/i;

const NAME = String.raw`[\w-]*(?:secret|token|passw(?:or)?d|passwd|pwd|_pass|api[_-]?key|(?:access|private|signing|admin|auth|encryption)[_-]?key|credential|authorization|service[_-]auth|cookie)[\w-]*`;
const VALUE = String.raw`(?<value>[^\s"'${'`'},;<>(){}\[\]\\]{10,})`;
const LIKELY = [
  new RegExp(String.raw`(?<name>${NAME})\\?["']?\s*(?::=|=>|[:=])\s*[brf]?\\?["'${'`'}]?(?:(?:Bearer|Basic|Token)\s+)?${VALUE}`, 'gi'),
  new RegExp(String.raw`name:\s*["']?(?<name>${NAME})["']?\s+value:\s*["']?${VALUE}`, 'gi'), // Kubernetes
  new RegExp(String.raw`\bpassword\s+'${VALUE}`, 'gi'), // SQL
  new RegExp(String.raw`(?:\s-u|--user)[=\s]*["']?[\w.@-]+:${VALUE}`, 'g'), // curl
  /\b[a-z][a-z0-9+.-]*:\/\/[^\s:@\/"']*:(?<value>[^\s@\/"']{8,})@(?!localhost\b|127\.0\.0\.1)/gi, // user:password@host
];
const NOT_A_SECRET_NAME = /(?:[_-]?(?:id|name|path|file|url|uri|type|version|length|count|limit|expiry|ttl|field|header|regex|pattern|arn)|Id|Name|Path|File|Url|Type)$/;
const PLACEHOLDER = /example|placeholder|your|change|dummy|fake|test|mock|sample|fixture|redacted|removed|insert|replace|xxx|\*\*|\.\.\.|…|^\$|\$\{|\$\(|^%|process\.env|os\.environ/i;

function secretLike(value, name = '') {
  if (NOT_A_SECRET_NAME.test(name) || PLACEHOLDER.test(value)) return false;
  return /[a-z]/i.test(value) && /\d/.test(value) && new Set(value).size >= 8 && !/^(?:[.~]?\/|https?:)/.test(value);
}

/** Kinds of secret in a text: known formats first, then anything that is named and shaped like one. */
export function secretsIn(text) {
  const kinds = findSecrets(text);
  const likely = LIKELY.some((re) => [...text.matchAll(re)].some((m) => secretLike(m.groups.value, m.groups.name)));
  return likely && !kinds.length ? ['a likely password or key'] : kinds;
}

/** Removes both kinds, for text that leaves this machine or is written to the log. */
export function redactAll(text) {
  text = redact(text);
  for (const re of LIKELY) text = text.replace(re, (...a) => { const g = a.at(-1); return secretLike(g.value, g.name) ? a[0].replace(g.value, () => '[secret removed]') : a[0]; });
  return text;
}
