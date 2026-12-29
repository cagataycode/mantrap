import { HOME, readFindings } from '../shared/store.js';
import { visible } from '../shared/text.js';

/** Prints every recorded finding as Markdown. */
export function report() {
  const rows = readFindings();
  const cell = (s) => visible(String(s ?? '')).replace(/\|/g, '\\|').replace(/\n/g, ' ');
  console.log(`# Security findings\n\n${rows.length} recorded in ${HOME}/findings.jsonl.\n\n| Time | Level | Where | Finding | Evidence |\n| --- | --- | --- | --- | --- |`);
  for (const r of rows) console.log(`| ${r.time} | ${r.level} | ${cell(r.package ?? r.from ?? r.tool)} | ${cell(r.message)} | ${cell([r.file && `${r.file}${r.line ? `:${r.line}` : ''}`, r.excerpt ?? r.input].filter(Boolean).join(' '))} |`);
  return 0;
}
