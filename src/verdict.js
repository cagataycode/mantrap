// Turns findings into a verdict. Fixed rules decide first. Jev can raise a verdict,
// and can clear one only when it rests on nothing but medium findings.
export const ORDER = { ok: 0, review: 1, block: 2 };
export const worst = (a, b) => (ORDER[a] >= ORDER[b] ? a : b);

export function ruleVerdict(findings) {
  if (findings.some((f) => f.level === 'block')) return 'block';
  if (findings.some((f) => f.level === 'high')) return 'review';
  return new Set(findings.filter((f) => f.level === 'medium').map((f) => f.id)).size >= 2 ? 'review' : 'ok';
}

// Starting points, not measured values. `installgate eval --jev` prints what is needed to set them.
export const JEV_CUTOFFS = { raise: 0.5, block: 0.9, clear: 0.05 };

export function withJev(verdict, findings, malicious, cut = JEV_CUTOFFS) {
  if (typeof malicious !== 'number') return verdict;
  if (malicious >= cut.block && verdict === 'review') return 'block';
  if (malicious >= cut.raise) return worst(verdict, 'review');
  if (malicious <= cut.clear && verdict === 'review' && !findings.some((f) => f.level === 'high')) return 'ok';
  return verdict;
}
