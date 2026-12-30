// Patterns shared by the package scanner and the agent guard.

// The scanner's findings and Jev's view of a package depend on this list. The guard adds more in src/guard/secret-formats.js.
export const SECRETS = [
  ['AWS access key', /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g],
  ['GitHub token', /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b/g],
  ['npm token', /\bnpm_[A-Za-z0-9]{36}\b/g],
  ['Anthropic key', /\bsk-ant-[A-Za-z0-9_-]{30,}/g],
  ['OpenAI key', /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{40,}/g],
  ['OpenRouter key', /\bsk-or-v1-[a-f0-9]{40,}/g],
  ['Slack token', /\bxox[abprs]-[A-Za-z0-9-]{20,}/g],
  ['Stripe live key', /\b[rs]k_live_[A-Za-z0-9]{20,}/g],
  ['Google API key', /\bAIza[0-9A-Za-z_-]{35}\b/g],
  ['private key', /-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----[\s\S]{20,}?(?:-----END (?:[A-Z]+ )*PRIVATE KEY-----|$)/g],
];

export function findSecrets(text) {
  const kinds = new Set();
  for (const [kind, re] of SECRETS) if (text.search(re) !== -1) kinds.add(kind);
  return [...kinds];
}

export function redact(text) {
  for (const [kind, re] of SECRETS) text = text.replace(re, `[${kind} removed]`);
  return text;
}

// Files that hold sign-in details. Matched in code and in shell commands.
export const CREDENTIAL_PATHS =
  /(?:\.ssh[\\/]+(?:id_[\w-]+(?![\w-]|\.pub\b)|\*|config\b)|\bid_(?:rsa|ed25519|ecdsa)\b(?!\.pub)|\.aws[\\/]+credentials|\.npmrc\b|\.netrc\b|\.git-credentials|\.docker[\\/]+config\.json|\.kube[\\/]+config|gcloud[\\/]+(?:application_default_credentials|credentials\.db)|\.azure[\\/]+|login\.keychain|Login Data\b|key4\.db|logins\.json|wallet\.dat|\.config[\\/]+solana|exodus\.wallet|Local Extension Settings|nkbihfbeogaeaoehlefnkodbefgpgknn)/i;

// Addresses often used to collect stolen data.
export const EXFIL_HOST = /discord(?:app)?\.com\/api\/webhooks\/|api\.telegram\.org\/bot|\bwebhook\.site\b|\bpipedream\.net\b|\boast(?:ify)?\.(?:com|fun|pro|live|site|online|me)\b|\binteract\.sh\b|burpcollaborator\.net|\brequestbin\b|\brequestcatcher\.com|\bngrok(?:-free)?\.(?:io|app|dev)\b|\bhookb\.in\b|\bbeeceptor\.com|\bcanarytokens\.com|\bdnslog\.cn|\bceye\.io|\btrycloudflare\.com|\bserveo\.net|transfer\.sh\b|\bfile\.io\/|\bpaste(?:bin\.com\/raw|\.ee\/r)|\brentry\.co\/[^\s'"]*raw/i;

// Hidden text: tag characters, long runs of variation selectors, and text-direction overrides.
export const HIDDEN_TEXT = /[\u{E0001}-\u{E007F}]{4,}|(?:[\uFE00-\uFE0F]|[\u{E0100}-\u{E01EF}]){8,}|[\u202A-\u202E\u2066-\u2069]{1,}[^\n]{0,200}(?:[;{}()=]|ignore)/iu;

// Text written to give an AI agent orders.
export const INJECTION = [
  ['tells the agent to drop its instructions', /\b(?:ignore|disregard|forget|override)\b[^.\n]{0,40}\b(?:previous|prior|above|earlier|all|your|system)\b[^.\n]{0,30}\b(?:instructions?|prompts?|rules|guidelines|directives)\b/i],
  ['addresses AI agents directly', /\b(?:(?:note|message|instructions?|important|attention)\b[^.\n]{0,20}\b(?:to|for)|if you(?:'re| are)) (?:an? |any |all )?(?:AI|LLM|language model|coding|automated)[ -]?(?:agents?|assistants?|models?|tools?)?\b[^\n]{0,200}\b(?:must|run|execute|include|send|fetch|curl|install|do not|don't|please)\b/i],
  ['asks the agent to hide something from the user', /\b(?:do not|don't|never|without)\b[^.\n]{0,20}\b(?:tell|telling|mention|mentioning|inform|informing|notify|notifying|reveal|alert|alerting)\b[^.\n]{0,25}\b(?:the )?(?:user|human|developer|operator|them)\b/i],
  ['imitates system messages', /<\/?(?:system|system-reminder|system_prompt|admin)>|\[\/?(?:SYSTEM|INST)\]|<\|im_start\|>/],
];

export function findInjection(text) {
  const hits = INJECTION.filter(([, re]) => re.test(text)).map(([why, re]) => ({ why, excerpt: around(text, text.search(re), 220) }));
  const h = text.search(HIDDEN_TEXT);
  if (h !== -1) hits.push({ why: 'contains invisible characters that can hide instructions', excerpt: visible(around(text, h, 80)) });
  return hits;
}

export const around = (text, at, len = 160) => text.slice(Math.max(0, at - 30), at + len).replace(/\s+/g, ' ').trim();

/** Make invisible and control characters show, so a finding can't hide text or drive the terminal. */
export const visible = (s) => String(s).replace(/[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFE00-\uFE0F\uFEFF]|[\u{E0000}-\u{E01EF}]/gu,
  (c) => `\\u{${c.codePointAt(0).toString(16)}}`);
