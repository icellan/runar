import { describe, it, expect } from 'vitest';
import { compile } from '../index.js';

/**
 * Issue #326: in a contract that reads `extractLocktime`, every further level
 * of nested built-in calls doubled the type check. `exprLevel`
 * (passes/locktime-domain.ts) computed the level of every argument for the
 * "is this a private helper?" lookup, and again for the built-in.
 *
 * Proves: from 16 to 22 nested calls the type check grows less than tenfold
 * (six doublings are 64-fold). Timings below 20 ms count as 20 ms, so a busy
 * machine does not decide the outcome. The control reads no locktime, so it
 * skips the analysis.
 * Does not prove: the other six tiers. The 60-level cases in
 * conformance/negatives/locktime-domain-cases.json, which every tier's own
 * suite replays, do not finish in a tier that walks the arguments twice.
 */
const source = (levels: number, read: string) => `
import { SmartContract, assert, cat, len, checkPreimage, extractLocktime, extractVersion } from 'runar-lang';
import type { ByteString, SigHashPreimage } from 'runar-lang';

class Nested extends SmartContract {
  constructor() { super(); }
  public run(a: ByteString, pre: SigHashPreimage) {
    assert(checkPreimage(pre));
    const joined: ByteString = ${'cat(a, '.repeat(levels)}a${')'.repeat(levels)};
    assert(${read}(pre) < 500000000n);
    assert(len(joined) > 0n);
  }
}
`;

/** Milliseconds of the best of three type checks. */
function typecheckMs(levels: number, read: string): number {
  const src = source(levels, read);
  let best = Infinity;
  for (let i = 0; i < 3; i++) {
    const start = performance.now();
    const r = compile(src, { fileName: 'Nested.runar.ts', typecheckOnly: true });
    best = Math.min(best, performance.now() - start);
    expect(r.diagnostics.filter((d) => d.severity === 'error').map((d) => d.message)).toEqual([]);
  }
  return best;
}

describe('#326: type check time of nested built-in calls', () => {
  it.each(['extractVersion', 'extractLocktime'])('with %s, 22 levels take about as long as 16', (read) => {
    expect(typecheckMs(22, read) / Math.max(typecheckMs(16, read), 20)).toBeLessThan(10);
  });
});
