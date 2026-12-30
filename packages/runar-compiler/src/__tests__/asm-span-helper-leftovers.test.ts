import { describe, it, expect } from 'vitest';
import { compile } from '../index.js';

/**
 * A private call leaves only its result, or the outputs of a span in it, for a
 * later `asm()` span that pops several slots.
 *
 * What this proves: the TS tier emits these bytes, fold OFF. The same shapes are
 * executed against the source, in all seven tiers, in
 * conformance/negatives/asm-operands-after-helper-call-execution-parity.test.ts,
 * which runs nightly only. What it does NOT prove: anything about execution.
 */
const hexOf = (helper: string, body: string): string => {
  const src = `import { UnsafeSmartContract, assert, asm } from 'runar-lang';
class C extends UnsafeSmartContract {
  constructor() { super(); }
  ${helper}
  public m(x: bigint, y: bigint) { ${body} }
}`;
  const r = compile(src, { fileName: 'C.runar.ts', disableConstantFolding: true });
  if (!r.success) throw new Error(r.diagnostics.map((d) => d.message).join('; '));
  return r.scriptHex!;
};
const INC = "const a: bigint = q + 0n; asm({ body: '8b', in_arity: 1, out_arity: 1 });";
const END = "const e: bigint = y + 0n; asm({ body: '9c', in_arity: 2, out_arity: 1 });";

describe('stack slots an asm() span finds after a private call', () => {
  it('drops an unread parameter and an unread local', () => {
    expect(hexOf('private k(q: bigint, r: bigint): bigint { const w: bigint = q + 9n; return q * 3n; }',
      `const u: bigint = this.k(x, x); ${END}`)).toBe('787b7859937b53957b75777c00939c');
  });

  it('keeps the output of a span that a further call or an if left', () => {
    expect(hexOf(`private h(q: bigint): void { ${INC} } private k(q: bigint): void { this.h(q); assert(q < 100n); }`,
      `this.k(x); ${END}`)).toBe('7c7600938b7c01649f697c00939c');
    expect(hexOf(`private k(q: bigint): void { if (q > 3n) { ${INC} } else { ${INC.replaceAll('a:', 'b:')} } assert(q < 100n); }`,
      `this.k(x); ${END}`)).toBe('7c7653a0637600938b677600938b687c01649f697c00939c');
  });

  it('refuses a call whose value nothing reads', () => {
    for (const k of ['void { assert(q < 100n); const w: bigint = q + 9n; }', 'bigint { return q * 2n; }']) {
      expect(() => hexOf(`private k(q: bigint): ${k}`, `const u: bigint = x + 1n; this.k(x); ${END}`))
        .toThrow(/nothing reads the value that a call or an `if` leaves here/);
    }
  });

  it('refuses an if arm that leaves a span output below a later value', () => {
    expect(() => hexOf(`private k(q: bigint): void { if (q > 3n) { ${INC} const w: bigint = q + 1n; } else { assert(q > 0n); } }`,
      `const d: bigint = x + 5n; this.k(x); ${END}`)).toThrow(/leaves an output below a later value of that arm/);
  });

  it('refuses arms whose spans have different effects on the enclosing slots', () => {
    const span = (hex: string, out: number): string => `asm({ body: '${hex}', in_arity: 1, out_arity: ${out} });`;
    for (const arms of [
      'if (x > 3n) { this.k(x); }',
      `if (x > 3n) { ${span('8b', 1)} } else { assert(x < 50n); }`,
      `if (x > 3n) { ${span('75', 0)} }`,
    ]) {
      expect(() => hexOf(`private k(q: bigint): void { ${INC} }`, `const c: bigint = x + 9n; ${arms} ${END}`))
        .toThrow(/the arms of an `if` have asm\(\) spans with different effects on the stack/);
    }
    // Two calls down, the span pops a slot of the method in between, whose name is that of a local of the caller.
    const nested = (hold: string): string => `private take(): void { ${span('75', 0)} } private own(r: bigint): void { const d: bigint = r + 3n; assert(d < 50n); this.take(); } ${hold}`;
    for (const hold of [
      'private hold(q: bigint): void { const d: bigint = q + 1n; this.take(); assert(q < 50n); }',
      'private hold(d: bigint): void { this.take(); }',
      'private hold(q: bigint): void { const d: bigint = q + 1n; this.own(5n); assert(q < 50n); }',
    ]) {
      const locals = 'const c: bigint = x + 9n; const d: bigint = x + 5n;';
      expect(() => hexOf(nested(hold), `${locals} if (x > 3n) { this.hold(x); } else { this.take(); } ${END}`))
        .toThrow(/the arms of an `if` have asm\(\) spans with different effects on the stack/);
      expect(hexOf(nested(hold), `${locals} if (x > 3n) { this.hold(x); } ${END}`)).toMatch(/^[0-9a-f]+$/);
    }
    // One arm pops the output of the call before the `if`, the other that of its own call.
    expect(() => hexOf(`private k(q: bigint): void { ${INC} }`,
      `this.k(x); if (x > 3n) { ${span('75', 0)} } else { this.k(x); ${span('75', 0)} } ${END}`))
      .toThrow(/the arms of an `if` have asm\(\) spans with different effects on the stack/);
    expect(hexOf('', `const c: bigint = x + 9n; const d: bigint = x + 5n; if (x > 3n) { ${span('75', 0)} } else { ${span('75', 0)} } ${END}`))
      .toBe('78599352795593537a53a063756775687c00939c');
  });
});

describe('an unread last local of a private method called in one arm, without asm()', () => {
  it('is dropped in the arm', () => {
    const src = `import { SmartContract, assert } from 'runar-lang';
class C extends SmartContract {
  constructor() { super(); }
  private tail(q: bigint): void { assert(q < 100n); const w: bigint = q + 9n; }
  public m(x: bigint, y: bigint) { if (x > 1n) { this.tail(x); } else { assert(x > -2n); } assert(x + 3n === y); }
}`;
    const r = compile(src, { fileName: 'C.runar.ts', disableConstantFolding: true });
    expect(r.diagnostics.filter((d) => d.severity === 'error')).toEqual([]);
    expect(r.scriptHex).toBe('7851a063787601649f695993756778528fa069687c53937c9c');
  });
});
