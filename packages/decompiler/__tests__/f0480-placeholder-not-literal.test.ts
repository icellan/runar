/**
 * F-0480 (CL-BUG-451): a constructor placeholder and a literal zero are both
 * the byte 0x00, so re-compiling to the same bytes cannot tell them apart.
 * The assert recognizer ignored `constructorSlots` even when they were given
 * and turned `assert(this.ok)` into `assert(false)`; without slots the
 * recovered `value > 0n` was reported as a plain success.
 *
 * Proves: with slots, an OP_0 at a slot offset is recovered as a property on
 * the assert-only shapes; without slots, the result names every OP_0 that may
 * be a placeholder; with slots given (even empty) nothing is ambiguous.
 * Does not prove: that slots taken from a wrong or foreign artifact are caught.
 */
import { describe, it, expect } from 'vitest';
import { compile } from 'runar-compiler';
import { decompile } from '../src/index.js';

const OK_FLAG = `
import { SmartContract, assert } from 'runar-lang';
class OkFlag extends SmartContract {
  readonly ok: boolean;
  constructor(ok: boolean) { super(ok); this.ok = ok; }
  public unlock() { assert(this.ok); }
}
`;

const THRESHOLD = `
import { SmartContract, assert } from 'runar-lang';
class Threshold extends SmartContract {
  readonly threshold: bigint;
  constructor(threshold: bigint) { super(threshold); this.threshold = threshold; }
  public unlock(value: bigint) { assert(value > this.threshold); }
}
`;

function build(source: string) {
  const r = compile(source, { fileName: 'Probe.runar.ts' });
  expect(r.success).toBe(true);
  return { hex: r.scriptHex!, slots: r.artifact!.constructorSlots! };
}

describe('F-0480: a constructor placeholder is not a literal zero', () => {
  it('assert(this.ok) with slots is not recovered as assert(false)', () => {
    const { hex, slots } = build(OK_FLAG);
    expect(hex).toBe('00');
    const res = decompile(hex, { constructorSlots: slots });
    expect(res.source).not.toContain('assert(false)');
    expect(res.recoveryPath).not.toBe('assert-recognizer');
    expect(res.source).toContain('this.prop0');
    expect(res.ok).toBe(true);
    expect(res.ambiguousPlaceholderOffsets).toBeUndefined();

    const again = compile(res.source, { fileName: '_Recovered.runar.ts' });
    expect(again.scriptHex).toBe(hex);
    expect(again.artifact!.constructorSlots!.map((s) => s.byteOffset)).toEqual([0]);
  });

  it('a slot in one link of an assert chain is recovered as a property', () => {
    const res = decompile('516900', { constructorSlots: [{ paramIndex: 0, byteOffset: 2 }] });
    expect(res.source).not.toContain('assert(false)');
    expect(res.source).toContain('this.prop0');
  });

  it('a real assert(false) is still recognized when the slots rule a placeholder out', () => {
    const res = decompile('00', { constructorSlots: [] });
    expect(res.recoveryPath).toBe('assert-recognizer');
    expect(res.source).toContain('assert(false)');
    expect(res.ambiguousPlaceholderOffsets).toBeUndefined();
  });

  it('without slots, every OP_0 that may be a placeholder is reported', () => {
    const flag = decompile(build(OK_FLAG).hex);
    expect(flag.ambiguousPlaceholderOffsets).toEqual([0]);
    const thr = decompile(build(THRESHOLD).hex);
    expect(thr.recoveryPath).toBe('symexec');
    expect(thr.ambiguousPlaceholderOffsets).toEqual([0]);
  });

  it('without slots, a script with no OP_0 is not flagged', () => {
    expect(decompile('51').ambiguousPlaceholderOffsets).toBeUndefined();
  });
});
