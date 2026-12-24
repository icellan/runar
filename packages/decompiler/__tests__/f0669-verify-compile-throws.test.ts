/**
 * F-0669 (CL-BUG-479): verifyDecompilation called `compile()` outside any try
 * (verifyDecompilationAnf already catches), so a throw from the compiler
 * escaped instead of becoming a verification verdict. The decompile() driver
 * and the refinement loop treat the result as data, so an escaping throw
 * aborted the whole decompilation rather than falling back to the next layer.
 *
 * Proves: with `compile()` throwing, verifyDecompilation returns a
 * `compile-error` verdict carrying the message and does not throw; with the
 * real compiler, an ordinary candidate still verifies as before.
 * Does not prove: which real inputs make the compiler throw (it is mocked).
 */
import { describe, it, expect, vi } from 'vitest';

const state = vi.hoisted(() => ({ throwOnCompile: false }));

vi.mock('runar-compiler', async (importOriginal) => {
  const actual = await importOriginal<typeof import('runar-compiler')>();
  return {
    ...actual,
    compile: (...args: Parameters<typeof actual.compile>) => {
      if (state.throwOnCompile) throw new Error('internal compiler boom');
      return actual.compile(...args);
    },
  };
});

import { verifyDecompilation } from '../src/verify.js';

describe('verifyDecompilation when compile() throws (F-0669)', () => {
  it('returns a compile-error verdict instead of throwing', () => {
    state.throwOnCompile = true;
    try {
      let verdict: ReturnType<typeof verifyDecompilation> | undefined;
      expect(() => {
        verdict = verifyDecompilation(new Uint8Array([0x51]), 'class X {}');
      }).not.toThrow();
      expect(verdict).toBeDefined();
      expect(verdict!.ok).toBe(false);
      if (verdict!.ok) return;
      expect(verdict!.kind).toBe('compile-error');
      if (verdict!.kind !== 'compile-error') return;
      expect(verdict!.message).toContain('internal compiler boom');
    } finally {
      state.throwOnCompile = false;
    }
  });

  it('control: a real candidate still verifies when compile() does not throw', () => {
    const src = `
import { SmartContract, assert } from 'runar-lang';
export class _Recovered extends SmartContract {
  constructor() { super(); }
  public _method0(_p0: bigint): void {
    assert(_p0 === 1n);
  }
}
`;
    const verdict = verifyDecompilation(new Uint8Array([0x00]), src);
    expect(verdict.ok).toBe(false);
    if (verdict.ok) return;
    expect(verdict.kind).toBe('byte-diff');
  });
});
