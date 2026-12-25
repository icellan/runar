/**
 * `lowerIf`'s stackMap-vs-physical-depth invariant.
 *
 * The branch/loop miscompile family all had one signature: `lowerIf` registers
 * FEWER stackMap names than the arms leave physical slots, so every later
 * operand resolves N-1 slots off. Because the stackMap is the compiler's only
 * model of the stack, nothing downstream notices — the result is a wrong-but-
 * accepted continuation, or an outright unspendable script.
 *
 * The invariant states the one thing that must always be true when `lowerIf`
 * returns:
 *
 *     parent stackMap depth + physical drops emitted after OP_ENDIF
 *       === the depth both arms ended at
 *
 * The naive form (`parent.depth === arm.depth`) is wrong: the post-ENDIF
 * reconcile legitimately ROLL/DROPs stale slots out from under the results, so
 * the drops have to be counted and added back.
 *
 * This is the same genre as the existing Layer B branch-balance guard (#99):
 * a codegen self-check, never a user error, that fails loudly at compile time
 * instead of on-chain. It emits no opcodes, so it is byte-neutral by
 * construction.
 *
 * NOT COVERED: which value sits in which slot (F-1199). Both checks compare
 * depths and names, so code that swaps a live value with a dead copy of the
 * same name passes them. That happened: two sibling `if`s that each rebind two
 * locals kept the depth right and checked the wrong value. That shape is refused
 * by a separate check (F-0031), and
 * conformance/negatives/n512-if-sink-stale-copy-lift-execution-parity.test.ts
 * runs it in all seven tiers on `Spend`. Only execution can show slot identity.
 */

import { describe, it, expect } from 'vitest';
import { compile, compileFromANF } from '../index.js';
import type { ANFBinding, ANFProgram } from '../ir/index.js';

function compileSource(source: string, disableConstantFolding: boolean) {
  return compile(source, { fileName: 'Inv.runar.ts', disableConstantFolding });
}

function contract(body: string, outputs: string): string {
  return `import { StatefulSmartContract } from 'runar-lang';

export class Inv extends StatefulSmartContract {
  p: bigint = 0n;
  a: bigint = 0n;
  b: bigint = 0n;
  constructor(seed: bigint) { super(seed); this.p = seed; }

  public go(x: bigint, flag: bigint) {
${body}
    this.addOutput(1000n, ${outputs});
  }
}
`;
}

/** Arm writes a property AND rebinds a merged local — two result kinds. */
const PROP_WRITE_K2 = contract(
  `    let na: bigint = 1n;
    let nb: bigint = 2n;
    if (flag > 0n) { this.p = x + 100n; na = x + 1n; } else { nb = x + 2n; }`,
  'this.p, na, nb',
);

const PROP_WRITE_K1 = contract(
  `    let na: bigint = 1n;
    if (flag > 0n) { this.p = x + 100n; na = x + 1n; } else { na = x + 2n; }`,
  'this.p, na, this.b',
);

/** Shapes that are known-good and MUST keep compiling — no spurious fires. */
const GOOD: Array<[string, string]> = [
  [
    'property write alone in the arm',
    contract(`    if (flag > 0n) { this.p = x + 100n; }`, 'this.p, this.a, this.b'),
  ],
  [
    'two property writes in each arm',
    contract(
      `    if (flag > 0n) { this.a = x + 1n; this.b = x + 2n; } else { this.a = x + 3n; this.b = x + 4n; }`,
      'this.p, this.a, this.b',
    ),
  ],
  [
    'K=2 merged locals',
    contract(
      `    let na: bigint = 1n;
    let nb: bigint = 2n;
    if (flag > 0n) { na = x + 1n; } else { nb = x + 2n; }`,
      'this.p, na, nb',
    ),
  ],
  [
    'K=1 merged local rebound in place by both arms',
    contract(
      `    let na: bigint = 1n;
    if (flag > 0n) { na = na + x; } else { na = na + 1n; }`,
      'this.p, na, this.b',
    ),
  ],
  [
    'K=2 merged locals dead after the if',
    contract(
      `    let na: bigint = 1n;
    let nb: bigint = 2n;
    if (flag > 0n) { na = x + 1n; nb = na + 1n; } else { nb = x + 2n; }`,
      'this.p, this.a, nb',
    ),
  ],
  [
    'loop-carried rebind under a nested if',
    contract(
      `    let acc: bigint = 0n;
    let wacc: bigint = 0n;
    for (let i = 0n; i < 2n; i++) {
      if (i < 5n) { acc = acc + x; wacc = wacc + acc; }
    }`,
      'this.p, acc, wacc',
    ),
  ],
  [
    'if-without-else rebinding a local',
    contract(
      `    let na: bigint = 1n;
    if (flag > 0n) { na = x + 1n; }`,
      'this.p, na, this.b',
    ),
  ],
];

describe('lowerIf stackMap-vs-physical-depth invariant', () => {
  for (const disableConstantFolding of [true, false]) {
    const mode = disableConstantFolding ? 'fold-OFF' : 'fold-ON';

    // The two shapes the invariant was built to catch. They used to compile
    // "successfully" to a script `Spend` rejects outright (locked funds); the
    // invariant then turned them into a compile error, which was containment,
    // not a fix — the source is legal Rúnar.
    //
    // CONVERTED TO ACCEPTING TESTS when the `if` node gained its multi-result
    // contract: an arm-written property is now a declared result of the `if`
    // alongside the merged locals, both arms materialise the whole result set
    // in the declared order, and the invariant holds because the compiler no
    // longer under-counts. The spend-level proof (deploy -> call -> `Spend`,
    // with the hand-derived post-state) lives in
    // packages/runar-testing/src/__tests__/branch-prop-write-with-merged-local-vm.ts.
    it(`${mode}: accepts a property write beside a K=2 merged local`, () => {
      const r = compileSource(PROP_WRITE_K2, disableConstantFolding);
      expect(r.diagnostics.map((d: { message: string }) => d.message).join('\n')).not.toMatch(
        /branch result depth|branch result layout/i,
      );
      expect(r.success).toBe(true);
    });

    it(`${mode}: accepts a property write beside a K=1 merged local`, () => {
      const r = compileSource(PROP_WRITE_K1, disableConstantFolding);
      expect(r.diagnostics.map((d: { message: string }) => d.message).join('\n')).not.toMatch(
        /branch result depth|branch result layout/i,
      );
      expect(r.success).toBe(true);
    });

    for (const [label, source] of GOOD) {
      it(`${mode}: accepts ${label}`, () => {
        const r = compileSource(source, disableConstantFolding);
        const messages = r.diagnostics.map((d: { message: string }) => d.message).join('\n');
        expect(messages).not.toMatch(/branch result depth|branch result layout/i);
        expect(r.success).toBe(true);
      });
    }
  }
});

/**
 * F-1199: the checks above must also be shown to FIRE. No source program can
 * reach them (04-anf-lower gives both arms the same results), so each case takes
 * the compiler's own ANF and damages one arm by hand.
 *
 * Proves: the layout check and the depth check refuse a mismatched arm through
 * `compileFromANF`, the `--ir` entry point, and the undamaged ANF compiles.
 * Does not prove: that every possible mismatch is caught, the other six tiers,
 * or slot identity (see the file header).
 */
describe('F-1199: lowerIf refuses arms that do not leave what the node declares', () => {
  type If = { kind: 'if'; then: ANFBinding[]; else: ANFBinding[]; results?: string[] };

  /** Compile, let `damage` edit the one result-declaring `if`, compile the ANF. */
  function lowerDamaged(source: string, damage: (node: If) => void): void {
    const r = compileSource(source, true);
    expect(r.success).toBe(true);
    const anf = r.anf as ANFProgram;
    const nodes = anf.methods
      .flatMap((m) => m.body)
      .map((b) => b.value as unknown as If)
      .filter((v) => v.kind === 'if' && (v.results?.length ?? 0) > 0);
    expect(nodes).toHaveLength(1);
    damage(nodes[0]!);
    compileFromANF(anf, { disableConstantFolding: true });
  }

  /** Turn a declared `if` into one that declares nothing: both arms lose the merge block. */
  function undeclare(node: If): void {
    for (const arm of ['then', 'else'] as const) {
      const block = node[arm].findIndex((b) => b.name.startsWith('__merge$'));
      expect(block).toBeGreaterThan(0);
      node[arm] = node[arm].slice(0, block);
    }
    delete node.results;
  }

  const temp = { name: 't900', value: { kind: 'load_const', value: 7n } } as ANFBinding;

  const TWO_PROPS = contract(
    `    if (flag > 0n) { this.a = x + 1n; this.b = x + 2n; } else { this.a = x + 3n; this.b = x + 4n; }`,
    'this.p, this.a, this.b',
  );
  const DEAD_LOCAL = contract(
    `    let na: bigint = 1n;
    if (flag > 0n) { this.p = x + 100n; na = x + 1n; } else { this.p = x + 2n; }`,
    'this.p, this.a, this.b',
  );

  it('control: the undamaged ANF compiles', () => {
    for (const source of [TWO_PROPS, DEAD_LOCAL, PROP_WRITE_K2]) {
      expect(() => lowerDamaged(source, () => {})).not.toThrow();
    }
  });

  it('control: two arms that agree compile without declaring results', () => {
    expect(() => lowerDamaged(TWO_PROPS, undeclare)).not.toThrow();
  });

  it('layout: the node declares its results in another order than the arms leave them', () => {
    expect(() => lowerDamaged(PROP_WRITE_K2, (node) => { node.results!.reverse(); }))
      .toThrow(/branch result layout mismatch — the then-arm/);
  });

  it('layout: the else-arm is missing its last result', () => {
    expect(() => lowerDamaged(PROP_WRITE_K2, (node) => { node.else.pop(); }))
      .toThrow(/branch result layout mismatch — the else-arm/);
  });

  // Both arms leave two slots, but their top slots have different names, so the
  // parent adopts only one: the signature of the 2026-08 miscompile family.
  it('depth: the else-arm ends in an unnamed value where the then-arm writes a property', () => {
    expect(() => lowerDamaged(TWO_PROPS, (node) => {
      undeclare(node);
      node.else[node.else.length - 1] = temp;
    })).toThrow(/branch result depth mismatch .*\+ 0 post-ENDIF drop\(s\) != arm depth/s);
  });

  it('depth: the else-arm ends in an unnamed value where the then-arm rebinds a local', () => {
    expect(() => lowerDamaged(DEAD_LOCAL, (node) => {
      undeclare(node);
      node.else.push(temp);
    })).toThrow(/branch result depth mismatch/);
  });
});
