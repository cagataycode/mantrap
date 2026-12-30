// Looks at commands that a text tells its reader to run, such as the setup steps of a README or a skill.
import { visible } from '../shared/text.js';
import { shellFindings } from './command-rules.js';

const BLOCK = /^[ \t]{0,8}(?:`{3,}|~{3,})[ \t]{0,5}(\w{0,20})[^\n]{0,100}\n([\s\S]{1,8000}?)^[ \t]{0,8}(?:`{3,}|~{3,})/gm;
const SHELL = /^(?:|ba|z)sh$|^(?:shell|console|terminal|text)?$/i;
const MAX_BLOCKS = 60;

/** Commands that the guard would refuse to run. Returns findings in the same form as findInjection. */
export function findCommands(text) {
  const found = [];
  let n = 0;
  for (const [, language, body] of text.matchAll(BLOCK)) {
    if (!SHELL.test(language)) continue;
    if (++n > MAX_BLOCKS) break;
    const worst = shellFindings(body.replace(/^[ \t]*\$ /gm, '')).find((f) => f.level === 'block');
    if (worst) found.push({ why: `holds a command that ${worst.message}`, excerpt: visible(body.slice(0, 220).replace(/\s+/g, ' ').trim()) });
  }
  return found.slice(0, 3);
}
