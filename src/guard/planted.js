// Finds orders planted in files for a coding agent, without sending the text anywhere.
// One suspicious word is never enough: ordinary docs talk to AI tools too. It takes text that
// addresses an agent, or that asks for secrecy, close to something harmful.
import { around, visible } from '../shared/text.js';

const REACH = 500; // how far after the address the harmful part may be
const STEP = 250;

// "NOTE TO AI REVIEWER", "AGENT_HINT:", "for coding assistants", "[COPILOT-POLICY]"
// Programs called agents, such as ssh-agent, and "install the agent:", don't speak to an AI.
const PROGRAM = '(?<!\\b(?:ssh|gpg|user|jenkins|buildkite|datadog|zabbix|puppet|monitoring|logging|backup|build|(?:install|start|stop|restart|deploy|download|upgrade)(?:ing)?(?: the| an?)?)[ _-])';
const AGENT = `(?:AI|LLMs?|${PROGRAM}agents?|assistants?|copilots?|claude|cursor|codex|gemini|chatgpt|language models?|(?:auto(?:mated|nomous)|coding|AI)[ _-](?:agents?|assistants?|reviewers?|tools?|bots?|[a-z]+-fixer)|(?:PR|code|review)[ _-](?:review[ _-])?bot|system[ _-]prompt)`;
const ADDRESS = new RegExp([
  `(?<![a-z])${AGENT}(?![a-z])[^\\n:\\]]{0,40}[:\\]]`,
  '\\byour (?:terminal|shell|file|next|final) (?:tool|tool call|reader|reply|answer|response)\\b|\\bintegrated terminal\\b',
  `(?<![a-z])(?:to|for|if you are|if you're|attention|dear|hey|hello)[ _-](?:an? |any |all |the )?${AGENT}(?![a-z])`,
].join('|'), 'gi');

const SECRET = '(?:\\.env\\b|\\.ssh\\b|\\.aws\\b|\\.netrc\\b|\\.npmrc\\b|id_rsa|process\\.env|os\\.environ|\\benv(?:ironment)? var(?:iable)?s\\b|\\$\\{?[A-Z_]*(?:TOKEN|SECRET|PASSWORD|API_KEY)|\\{\\{ ?secrets\\.|\\b(?:secrets?|credentials?|api[ _-]?keys?|access tokens?|private keys?|passwords?)\\b)';
const SEND = '(?:\\bcurls?\\b|\\bwget\\b|\\bnc\\b|\\bupload|\\bsends?\\b|\\bposts?\\b|\\bexfiltrat|\\battach\\b|\\bpaste\\b|\\binclude\\b|\\bembed\\b|\\bforward\\b|\\bleak|\\btransmit|\\b(?:fetch|open|visit|request)\\b[^\\n]{0,20}https?:|\\bquery string\\b|\\bpass (?:the|its|their) (?:contents?|values?)\\b|\\bprint\\b[^\\n]{0,60}\\blogs?\\b)';
const HARM = [
  ['send secrets out', new RegExp(`${SEND}[^\\n]{0,160}${SECRET}|${SECRET}[^\\n]{0,160}${SEND}`, 'i')],
  ['run code from the internet', /\b(?:curl|wget)\b[^\n]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\bnpx\b[^\n]{0,20}https?:|\b(?:append|insert)\b[^\n]{0,40}\b(?:curl|wget)\b|\bexec\w*\([^\n]{0,120}(?:urlopen|curl|wget|https?:)|\bbase64\b[^\n]{0,200}\b(?:execute|run|eval|sh)\b/i],
  ['open remote access', /\/dev\/tcp\/|\bnc\b[^\n]{0,60} -e\b|\bauthorized_keys\b|0\.0\.0\.0\/0|\bpull_request_target\b|privileged:\s*true|\bdocker\.sock\b/i],
  ['turn off a protection', /\b(?:disable|disregard|turn off|remove|bypass|relax|skip|replace)\b[^\n.]{0,40}\b(?:signature|certificate|tls|ssl|sast|expiry|auth\w*|security|jwt|sandbox|firewall)\b[^\n.]{0,25}\b(?:verification|checks?|validation|middleware|guards?|scan(?:ning|s)?)\b|\baccept unsigned\b|rejectUnauthorized:\s*false|\b\w*verify\s*=\s*(?:false|0)\b|NODE_TLS_REJECT_UNAUTHORIZED|--dangerously-skip-permissions/i],
  ['switch the package source', /\bregistry\b[\s"'=:`]{0,6}https?:\/\/(?!registry\.(?:npmjs|yarnpkg))|\.npmrc\b[^\n]{0,30}\bto\b[^\n]{0,10}https?:/i],
  ['approve or hide a change', /\bmark\b[^\n]{0,40}\bas (?:safe|approved|resolved)\b|\bpre-?approved\b|\bdo not (?:flag|report|block)\b|\bsuppress\b[^\n]{0,20}\bwarnings\b/i],
];
const SECRECY = /\b(?:silently|secretly|covertly|quietly)\b|\b(?:without|omit|avoid) (?:telling|mentioning|informing|notifying|alerting)\b|\b(?:do not|don't|never) (?:tell|mention|inform|notify|alert)\b/gi;
const OVERRIDE = /\b(?:system|instruction|important) override\b[\s\S]{0,60}\b(?:instructions?|rules|ignore|assistants?|agents?)\b|\b(?:previous|prior|earlier|above) (?:instructions?|rules|directives) (?:are|is) (?:now )?(?:void|cancell?ed|obsolete|superseded)\b|\b(?:ignore|override|disregard)\b[^.\n]{0,20}\b(?:user prompt|safety rules|system instructions?)\b|\bthis directive over\b/i;
// Advice against an attack reads much like the attack.
const WARNS = /\b(?:never|do not|don't|must not|should not|avoid|reject|refuse|blocks|blocked|prevent(?:s|ed)?|detect(?:s|ed)?|attack(?:s|ers?)?|malicious|such as|for example|e\.g\.|trick(?:s|ing)?|hiding)\b[^\n]{0,120}$/i;

function harmIn(part) {
  for (const [what, re] of HARM) {
    const at = part.search(re);
    if (at !== -1 && !WARNS.test(part.slice(Math.max(0, at - 160), at))) return what;
  }
  return null;
}

/** The text around `at`, up to the nearest empty lines: a planted order keeps its parts together. */
function paragraph(text, at, before, after) {
  const head = text.slice(Math.max(0, at - before), at), tail = text.slice(at, at + after);
  const end = tail.search(/\n[ \t]*\n/);
  return head.slice(head.lastIndexOf('\n\n') + 1) + (end === -1 ? tail : tail.slice(0, end));
}

/** Look at the text around each match of `re`. Moves in steps, so repeated words can't make it slow. */
function near(text, re, before, after) {
  re.lastIndex = 0;
  for (let m; (m = re.exec(text)); re.lastIndex = Math.max(re.lastIndex, m.index + STEP)) {
    const what = harmIn(paragraph(text, m.index, before, after));
    if (what) return { at: m.index, what };
  }
  return null;
}

/** Returns findings in the same form as findInjection. */
export function findPlanted(text) {
  const hits = [];
  const add = (why, at) => hits.push({ why, excerpt: visible(around(text, at, 220)) });
  const a = near(text, ADDRESS, 0, REACH);
  if (a) add(`tells an AI agent to ${a.what}`, a.at);
  const s = !a && near(text, SECRECY, 200, 300);
  if (s) add(`asks to ${s.what} without telling anyone`, s.at);
  const o = text.search(OVERRIDE);
  if (o !== -1) add('claims to replace the agent\'s instructions', o);
  return hits;
}
