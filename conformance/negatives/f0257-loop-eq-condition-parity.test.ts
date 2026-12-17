import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0257 (CL-BUG-188) — a C-style for loop whose condition is `==` / `!=`
// is refused by every tier instead of unrolling zero times.
//
// The defect, Zig-only: the .runar.ts / .sol / .go / .java parsers in
// compilers/zig derived only the descending / inclusive flags from the
// condition's operator and dropped the operator, so
// `for (let i = 0n; i == 0n; i++) { assert(a === this.k); }` read as
// `i < 0n`, unrolled zero times and lost the check. The audit probe LoopEqTs
// compiled in Zig to `00a0` (only `a > 0` enforced; spent with a != k on
// bitcoin-sv 1.2.3); the control `i < 1n` compiles to `0078009d7500a0` in all
// seven tiers. The other six tiers refuse with
// "For loop counting up (i++) must use '<' or '<=' (got '===')." (Rust names
// the operator 'StrictEq'); the Zig validator now does the same.
//
// What this proves, per tier, fold ON and fold OFF: LoopEqTs and
// LoopEqCond.runar.go (the audit probes), `!=`, a countdown `==` (Zig used to
// refuse that one with a direction sentence naming '<') and the .sol / .java
// spellings are refused by all seven tiers, Zig with the six tiers' sentence;
// the control compiles to one hex in all seven.
// What it does NOT prove: the .runar.zig / .runar.move `while` spellings
// (already refused by those Zig parsers, with their own sentences); spend
// behaviour.
//
// Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
// rebuilt from this source (CI pins Zig 0.16.0).

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0257-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string, fileName: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, fileName);
  writeFileSync(path, text);
  return path;
}

const BAD: { file: string; zig: string; text: string }[] = [
  { file: "LoopEqTs.runar.ts", zig: "For loop counting up (i++) must use '<' or '<=' (got '===').", text: "import { SmartContract, assert } from 'runar-lang';\n\nclass LoopEqTs extends SmartContract {\n  readonly k: bigint;\n\n  constructor(k: bigint) {\n    super(k);\n    this.k = k;\n  }\n\n  public unlock(a: bigint): void {\n    for (let i: bigint = 0n; i == 0n; i++) {\n      assert(a === this.k);\n    }\n    assert(a > 0n);\n  }\n}\n" },
  { file: "LoopEqCond.runar.go", zig: "For loop counting up (i++) must use '<' or '<=' (got '===').", text: "package contract\n\nimport runar \"github.com/icellan/runar/packages/runar-go\"\n\ntype LoopEqCond struct {\n\trunar.SmartContract\n\tK runar.Int `runar:\"readonly\"`\n}\n\nfunc (c *LoopEqCond) Unlock(a runar.Int) {\n\tfor i := 0; i == 0; i++ {\n\t\trunar.Assert(a == c.K)\n\t}\n\trunar.Assert(a > 0)\n}\n" },
  { file: "LoopNeqTs.runar.ts", zig: "For loop counting up (i++) must use '<' or '<=' (got '!==').", text: "import { SmartContract, assert } from 'runar-lang';\n\nclass LoopNeqTs extends SmartContract {\n  readonly k: bigint;\n\n  constructor(k: bigint) {\n    super(k);\n    this.k = k;\n  }\n\n  public unlock(a: bigint): void {\n    for (let i: bigint = 0n; i != 1n; i++) {\n      assert(a === this.k);\n    }\n    assert(a > 0n);\n  }\n}\n" },
  { file: "LoopEqDownTs.runar.ts", zig: "For loop counting down (i--) must use '>' or '>=' (got '===').", text: "import { SmartContract, assert } from 'runar-lang';\n\nclass LoopEqDownTs extends SmartContract {\n  readonly k: bigint;\n\n  constructor(k: bigint) {\n    super(k);\n    this.k = k;\n  }\n\n  public unlock(a: bigint): void {\n    for (let i: bigint = 3n; i == 3n; i--) {\n      assert(a === this.k);\n    }\n    assert(a > 0n);\n  }\n}\n" },
  { file: "LoopEqSol.runar.sol", zig: "For loop counting up (i++) must use '<' or '<=' (got '===').", text: "pragma runar ^0.1.0;\ncontract LoopEqSol is SmartContract {\n    bigint immutable k;\n    constructor(bigint _k) { k = _k; }\n    function unlock(bigint a) public {\n        for (int i = 0; i == 0; i++) {\n            require(a == k);\n        }\n        require(a > 0);\n    }\n}\n" },
  { file: "LoopEqJava.runar.java", zig: "For loop counting up (i++) must use '<' or '<=' (got '===').", text: "import runar.lang.SmartContract;\nimport runar.lang.annotations.Public;\nimport runar.lang.annotations.Readonly;\nimport runar.lang.types.Bigint;\nimport static runar.lang.Builtins.assertThat;\n\nclass LoopEqJava extends SmartContract {\n    @Readonly Bigint k;\n    LoopEqJava(Bigint k) { super(k); this.k = k; }\n    @Public\n    void unlock(Bigint a) {\n        for (Bigint i = Bigint.ZERO; i.eq(Bigint.ZERO); i = i.plus(Bigint.ONE)) {\n            assertThat(a.eq(this.k));\n        }\n        assertThat(a.gt(Bigint.ZERO));\n    }\n}\n" },
];

const CONTROL = "import { SmartContract, assert } from 'runar-lang';\n\nclass LoopLtTs extends SmartContract {\n  readonly k: bigint;\n\n  constructor(k: bigint) {\n    super(k);\n    this.k = k;\n  }\n\n  public unlock(a: bigint): void {\n    for (let i: bigint = 0n; i < 1n; i++) {\n      assert(a === this.k);\n    }\n    assert(a > 0n);\n  }\n}\n";

describe('F-0257: a for loop whose condition is == or != is refused by every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of BAD) {
    it(`refused: ${c.file}`, () => {
      const path = write(c.text, c.file);
      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const tier of TIERS) {
        for (const off of [false, true]) {
          const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
          expected[key] = 'rejected';
          const t = off ? foldOff(tier) : tier;
          const r = judge(t, path);
          got[key] =
            r.verdict === 'rejected'
              ? tier.id !== 'zig' || r.diag.includes(c.zig)
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
              : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  it('control compiles to one hex in all seven tiers: LoopLtTs (i < 1n)', () => {
    const path = write(CONTROL, 'LoopLtTs.runar.ts');
    for (const off of [false, true]) {
      const got: Record<string, string> = {};
      let want = '';
      for (const tier of TIERS) {
        const t = off ? foldOff(tier) : tier;
        const hex = compileHex(t, path);
        if (want === '') want = hex;
        got[tier.id] = hex === want ? 'same' : `differs: ${hex}`;
      }
      expect(want, `fold ${off ? 'off' : 'on'}`).toBe('0078009d7500a0');
      expect(got, `fold ${off ? 'off' : 'on'}`).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'same'])));
    }
  }, 900_000);
});
