/**
 * F-0479 (CL-BUG-450): the arity pre-scan recursed once per OP_IF with no
 * depth cap, ahead of the MAX_IF_NESTING guard in the main walker, so a 60 KB
 * script of nested OP_IFs threw RangeError out of decompile().
 *
 * Proves: past the nesting cap the lifter returns a clean failure for OP_IF,
 * OP_NOTIF and ELSE-arm nesting, decompile() still reaches its raw_script
 * floor, and a script at the cap is not refused for its nesting.
 * Does not prove: that every other hostile shape is free of exceptions.
 */
import { describe, it, expect } from 'vitest';
import { hexToBytes } from 'runar-testing';
import { decompile, disassemble, emptyDB, liftStraightLine } from '../src/index.js';

const N = 20_000;

function lift(hex: string) {
  return liftStraightLine(disassemble(hexToBytes(hex)));
}

describe('F-0479: deeply nested OP_IF does not overflow the lifter', () => {
  const shapes: Array<[string, string]> = [
    ['OP_IF', '51'.repeat(N) + '63'.repeat(N) + '51' + '68'.repeat(N)],
    ['OP_NOTIF', '51'.repeat(N) + '64'.repeat(N) + '51' + '68'.repeat(N)],
    ['OP_IF nested in the ELSE arm', '51'.repeat(N) + '6367'.repeat(N) + '51' + '68'.repeat(N)],
  ];
  for (const [name, hex] of shapes) {
    it(`${name}: refuses with the nesting reason instead of throwing`, () => {
      const res = lift(hex);
      expect(res.ok).toBe(false);
      if (res.ok) return;
      expect(res.reason).toContain('nesting deeper than 16');
    });
  }

  it('decompile() falls through to raw_script', () => {
    // Empty fingerprint DB: matching 60,000 ops against the real one takes 40 s
    // and has no part in this defect.
    const res = decompile(shapes[0]![1], { db: emptyDB() });
    expect(res.recoveryPath).toBe('raw_script');
    expect(res.ok).toBe(true);
  });

  it('16 levels are still within the cap', () => {
    const res = lift('51'.repeat(16) + '6351'.repeat(16) + '68'.repeat(16));
    if (!res.ok) expect(res.reason).not.toContain('nesting deeper');
  });
});
