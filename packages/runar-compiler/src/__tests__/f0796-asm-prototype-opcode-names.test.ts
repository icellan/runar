import { describe, it, expect } from 'vitest';
import { compile } from '../index.js';

// F-0796 (CL-BUG-375): asm() body-array opcode names were looked up on a
// plain object literal, so `constructor`, `toString`, `__proto__`,
// `hasOwnProperty` and `valueOf` resolved to Object.prototype members. The
// member's text was spliced in as "hex" and refused late and confusingly
// ("asm() body has odd hex length (37)", "ByteString literal 'function
// Object() { [native code] }51' has odd length"). Go, Rust, Python, Ruby,
// Java and Zig refuse each with "Unknown opcode '<name>' in asm() body array".
//
// What this proves: the TS tier refuses each prototype member name with the
// shared sentence at parse, and a real opcode still compiles.
// What it does NOT prove: other tiers (probed by hand, all refuse), on chain.

const src = (elem: string) => `import { UnsafeSmartContract, asm } from 'runar-lang';
class TE3 extends UnsafeSmartContract {
  constructor() {
    super();
  }

  public unlock() {
    asm({ body: [${elem}, OP_TRUE], in_arity: 0, out_arity: 1 });
  }
}
`;

describe('F-0796: asm() opcode names are own keys of the opcode table only', () => {
  for (const name of ['constructor', 'toString', '__proto__', 'hasOwnProperty', 'valueOf']) {
    it(`refuses '${name}' as an unknown opcode`, () => {
      const r = compile(src(name), { fileName: 'TE3.runar.ts' });
      expect(r.success).toBe(false);
      const errs = r.diagnostics.filter((d) => d.severity === 'error').map((d) => d.message);
      expect(errs).toContain(
        `Unknown opcode '${name}' in asm() body array. Expected an OP_* identifier (e.g. OP_DUP, OP_HASH160) or a push(...) call.`,
      );
      expect(errs.join('\n')).not.toMatch(/odd hex length|native code|non-hex/);
    });
  }

  it('control: a real opcode still compiles', () => {
    const r = compile(src('OP_DUP'), { fileName: 'TE3.runar.ts' });
    expect(r.success).toBe(true);
    expect(r.scriptHex).toBe('7651');
  });
});
