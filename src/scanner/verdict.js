// Turns findings into a verdict. Fixed rules decide first. Jev can raise a verdict. When it is almost sure
// that a package is harmless, a block becomes a question, and a review of nothing but medium findings is cleared.
// A package on npm's malware list always stays blocked.
export const ORDER = { ok: 0, review: 1, block: 2 };
export const worst = (a, b) => (ORDER[a] >= ORDER[b] ? a : b);

export function ruleVerdict(findings) {
  if (findings.some((f) => f.level === 'block')) return 'block';
  if (findings.some((f) => f.level === 'high')) return 'review';
  return new Set(findings.filter((f) => f.level === 'medium').map((f) => f.id)).size >= 2 ? 'review' : 'ok';
}

// Chosen on the tuning set in eval/, and checked there for jev-1.16.0. Check them again when the model changes.
// Dependencies use a higher bar, because one install can bring in hundreds of them.
export const JEV_CUTOFFS = { raise: 0.4, raiseDependency: 0.7, block: 0.9, clear: 0.05 };

export function withJev(verdict, findings, malicious, direct = true, cut = JEV_CUTOFFS) {
  if (typeof malicious !== 'number') return verdict;
  if (malicious >= cut.block && verdict === 'review') return 'block';
  if (malicious >= (direct ? cut.raise : cut.raiseDependency)) return worst(verdict, 'review');
  if (malicious <= cut.clear && verdict === 'block' && !findings.some((f) => f.id === 'known-malware')) return 'review';
  if (malicious <= cut.clear && verdict === 'review' && !findings.some((f) => f.level === 'high')) return 'ok';
  return verdict;
}
