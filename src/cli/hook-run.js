// What Claude Code calls: reads one event from stdin and answers in Claude Code's format.
import { after } from '../guard/after.js';
import { before } from '../guard/before.js';

export async function hookRun() {
  let input = {};
  const reply = (o) => process.stdout.write(JSON.stringify(o));
  try {
    const chunks = [];
    for await (const c of process.stdin) chunks.push(c);
    input = JSON.parse(Buffer.concat(chunks).toString('utf8')) ?? {};
    if (input.hook_event_name === 'PreToolUse') {
      const r = await before(input);
      if (r.decision) reply({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: r.decision, permissionDecisionReason: `Installgate: ${r.reason}${r.decision === 'deny' ? '\nExplain this to the user. Do not look for another way to run it.' : ''}` } });
      else if (r.notes.length) reply({ systemMessage: `Installgate: ${r.notes.join(' ')}` });
    } else if (input.hook_event_name === 'PostToolUse') {
      const note = await after(input);
      if (note) reply({ hookSpecificOutput: { hookEventName: 'PostToolUse', additionalContext: note } });
    }
    return 0;
  } catch (e) {
    // A check that failed is not a pass: hand the decision to the person.
    if (input.hook_event_name === 'PostToolUse') { reply({ systemMessage: `Installgate could not check this result: ${e.message}` }); return 0; }
    reply({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'ask', permissionDecisionReason: `Installgate could not check this call: ${e.message}` } });
    return 0;
  }
}
