import { describe, it, expect } from 'vitest';
import { parse } from '../passes/01-parse.js';
import { validate } from '../passes/02-validate.js';
import { lowerToANF } from '../passes/04-anf-lower.js';
import { findLoopVariableWrites } from '../passes/loop-var-write.js';
import type { ContractNode, Statement } from '../ir/index.js';

/**
 * F-0028 — the loop variable is read-only inside the loop body (TS tier unit
 * coverage; the seven-tier gate is
 * `conformance/negatives/f0028-loop-variable-read-only.test.ts`).
 *
 * Proves, for the TypeScript tier only:
 *   - the validator reports the write at the WRITE's line, not the loop's;
 *   - `lowerToANF`, a public export that runs no validator, refuses the same
 *     program on its own (the backstop);
 *   - the scope rule: a shadowing `let` hides the iterator only for the rest
 *     of its own block, and a nested loop of the same name owns the name.
 * Does NOT prove: the backstops of the other six tiers (the same helper is
 * called from each tier's for-lowering, but only the validator path is
 * driven cross-tier), or anything about execution.
 */

const wrap = (body: string) => `import { SmartContract, assert } from 'runar-lang';

class Probe extends SmartContract {
  readonly n: bigint;
  constructor(n: bigint) { super(n); this.n = n; }
  public verify(x: bigint): void {
    let s: bigint = 0n;
    for (let i: bigint = 0n; i < 3n; i++) {
${body}
    }
    assert(s === x + this.n);
  }
}
`;

function contractOf(source: string): ContractNode {
  const r = parse(source, 'Probe.runar.ts');
  if (!r.contract) throw new Error(r.errors.map((e) => e.message).join(', '));
  return r.contract;
}

function loopBody(c: ContractNode): Statement[] {
  const loop = c.methods[0]!.body.find((s) => s.kind === 'for_statement');
  if (!loop || loop.kind !== 'for_statement') throw new Error('no loop');
  return loop.body;
}

const SENTENCE = /Cannot assign to 'i' inside the loop body: the loop variable is read-only\./;

describe('F-0028: loop variable is read-only in the loop body (TS tier)', () => {
  it('validator reports the write at the line of the write', () => {
    const c = contractOf(wrap(`      s = s + i;\n      i = i + 1n;`));
    const errs = validate(c).errors.filter((e) => SENTENCE.test(e.message));
    expect(errs).toHaveLength(1);
    // Line 10 of the wrapped source is `i = i + 1n;`; the loop header is line 8.
    expect(errs[0]!.loc?.line).toBe(10);
  });

  it('lowerToANF refuses the program without the validator having run', () => {
    const c = contractOf(wrap(`      s = s + i;\n      i = i + 1n;`));
    expect(() => lowerToANF(c)).toThrow(SENTENCE);
  });

  it('lowerToANF still lowers a loop that only reads its iterator', () => {
    const c = contractOf(wrap(`      s = s + i;`));
    expect(() => lowerToANF(c)).not.toThrow();
  });

  it('a shadowing declaration hides the iterator only for the rest of its block', () => {
    const shadowed = contractOf(wrap(`      let i: bigint = x;\n      i = i + 1n;\n      s = s + i;`));
    expect(findLoopVariableWrites(loopBody(shadowed), 'i')).toHaveLength(0);

    // The write comes BEFORE the shadowing declaration: it hits the iterator.
    const before = contractOf(wrap(`      i = i + 1n;\n      let i: bigint = x;\n      s = s + i;`));
    expect(findLoopVariableWrites(loopBody(before), 'i')).toHaveLength(1);

    // A shadow inside an if arm does not cover a write after the if.
    const leaked = contractOf(
      wrap(`      if (x > 0n) {\n        let i: bigint = x;\n        s = s + i;\n      }\n      i = 0n;`),
    );
    expect(findLoopVariableWrites(loopBody(leaked), 'i')).toHaveLength(1);
  });

  it('a nested loop of the same name owns the name; one of another name does not', () => {
    const same = contractOf(wrap(`      for (let i: bigint = 0n; i < 2n; i++) {\n        s = s + i;\n      }`));
    expect(findLoopVariableWrites(loopBody(same), 'i')).toHaveLength(0);

    const other = contractOf(wrap(`      for (let j: bigint = 0n; j < 2n; j++) {\n        i++;\n        s = s + j;\n      }`));
    expect(findLoopVariableWrites(loopBody(other), 'i')).toHaveLength(1);
  });
});
