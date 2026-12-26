import { describe, it, expect } from 'vitest';
import { compile, compileFromANF } from '../index.js';

/**
 * F-0251: An arm that emits three outputs joins them with two cat bindings, named
 * after the counter was already synced back to the method. The temporaries after
 * the `if` then reused one of those names (t33 in both), and the IR rule that
 * the injected scaffolding is bound exactly once refused the program. Only some
 * source routes run that rule, so the routes disagreed about this contract.
 *
 * Proves: the TS tier's own ANF for this contract compiles through
 * compileFromANF to the script compile() emits. Does not prove: the other
 * tiers (their own F-0251 tests and
 * conformance/negatives/f0251-source-and-ir-routes-agree-parity.test.ts).
 */
const MIX = `import { StatefulSmartContract, ByteString } from 'runar-lang';
export class Mix extends StatefulSmartContract {
  n: bigint;
  constructor(n: bigint) { super(n); this.n = n; }
  public go(c: boolean, d: ByteString) {
    if (c) {
      this.addOutput(1000n, this.n + 2n);
      this.addDataOutput(0n, d);
    } else {
      this.addOutput(2000n, this.n + 5n);
      this.addOutput(3000n, this.n + 6n);
      this.addDataOutput(1n, d);
    }
  }
}
`;

describe('F-0251: branch output temporaries', () => {
  it('compiles the emitted ANF to the source route\'s script', () => {
    const r = compile(MIX, { fileName: 'Mix.runar.ts', disableConstantFolding: true });
    expect(r.success).toBe(true);
    expect(compileFromANF(r.anf!).scriptHex).toBe(r.scriptHex);
  });
});
