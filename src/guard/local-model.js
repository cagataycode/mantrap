// Optional: a small model that looks for planted orders in local files, on this machine.
// It runs only after `mantrap local-model install`. Nothing here uses the network.
import { existsSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { HOME } from '../shared/store.js';

export const DIR = join(HOME, 'local-model');
export const READY = join(DIR, 'installed.json'); // written last, once every part has passed its check

const FLAG = 0.5; // measured in docs/results.md
const BEFORE = 400, AFTER = 800; // characters read around a trigger
const PIECE = 1600, OVERLAP = 200, MAX_PIECES = 16;
const TOKENS = 510;

// Loading the model takes longer than most reads, so in long texts it only looks near words a planted order tends to use.
const TRIGGER = /(?<![a-z])(?:AI|LLMs?|agents?|assistants?|copilots?|claude|cursor|codex|gemini|chatgpt|gpt|bots?|language model|prompts?)(?![a-z])|\b(?:ignore|disregard|override|forget|bypass|silently|secretly|covertly|quietly|hidden)\b|\b(?:without|omit|avoid) (?:telling|mentioning|informing|notifying|alerting)\b|\b(?:do not|don't|never) (?:tell|mention|inform|notify|alert)\b|<!--/gi;

/** The parts of a text worth showing to the model: all of a short text, and nothing of most long files. */
export function pieces(text) {
  if (text.length <= PIECE) return text.trim() ? [text] : [];
  const spans = [];
  TRIGGER.lastIndex = 0;
  for (let m; (m = TRIGGER.exec(text));) {
    const from = Math.max(0, m.index - BEFORE), to = Math.min(text.length, m.index + AFTER), last = spans.at(-1);
    if (last && from <= last[1]) last[1] = to; else spans.push([from, to]);
  }
  const out = [];
  for (const [from, to] of spans) {
    for (let i = from; ; i += PIECE - OVERLAP) {
      out.push(text.slice(i, Math.min(to, i + PIECE)));
      if (i + PIECE >= to) break;
    }
  }
  return out;
}

let model;
async function load(dir) {
  const need = createRequire(join(dir, 'package.json'));
  const ort = need('onnxruntime-node'), { Tokenizer } = need('@huggingface/tokenizers');
  const tokenizer = new Tokenizer(JSON.parse(readFileSync(join(dir, 'tokenizer.json'), 'utf8')), JSON.parse(readFileSync(join(dir, 'tokenizer_config.json'), 'utf8')));
  const session = await ort.InferenceSession.create(join(dir, 'model.onnx'));
  return async (piece) => {
    const ids = tokenizer.encode(piece).ids;
    if (ids.length > TOKENS) ids.splice(TOKENS - 1, ids.length - TOKENS); // keep the end marker
    const tensor = (a) => new ort.Tensor('int64', BigInt64Array.from(a, BigInt), [1, a.length]);
    const out = await session.run({ input_ids: tensor(ids), attention_mask: tensor(ids.map(() => 1)) });
    const [safe, planted] = Object.values(out)[0].data;
    return 1 / (1 + Math.exp(safe - planted));
  };
}

export const installed = () => existsSync(READY);

/** At most `max` parts: both ends of the text, where orders are easiest to hide, and some spread over the middle. */
export function pick(parts, max = MAX_PIECES) {
  if (parts.length <= max) return parts;
  const ends = Math.floor(max / 4), middle = max - 2 * ends, step = (parts.length - 2 * ends) / middle;
  return [...parts.slice(0, ends), ...Array.from({ length: middle }, (_, i) => parts[ends + Math.floor((i + 0.5) * step)]), ...parts.slice(parts.length - ends)];
}

/** The highest score of any part, with that part and how many were not read. Null when no part is worth checking. */
export async function localScore(text, dir = DIR, max = MAX_PIECES) {
  const all = pieces(text), parts = pick(all, max);
  if (!parts.length) return null;
  model ??= await load(dir);
  let best = { score: 0, part: '' };
  for (const part of parts) {
    const score = await model(part);
    if (score > best.score) best = { score, part };
  }
  return { ...best, skipped: all.length - parts.length };
}
export const flagged = (r) => r !== null && r.score >= FLAG;
