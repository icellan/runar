import { describe, it, expect } from 'vitest';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex } from './tier-harness.js';

/**
 * F-0053 — an assignment-form loop update whose direction disagrees with the
 * loop condition is refused by every tier.
 *
 * The unrolled loop carries `{start, step, count}`. Five tiers (ts, go,
 * python, ruby, java) read the step sign only from `i++` / `i--`; for the
 * assignment spelling (`i = i - 1`, which is what `.runar.zig`'s
 * `: (i -= 1)` and `.runar.java`'s `i = i.minus(Bigint.ONE)` lower to) they
 * took the sign from the CONDITION instead. So
 *
 *   var i: i64 = 0;
 *   while (i < 3) : (i -= 1) { sum = sum + i; }
 *
 * -- a loop that never terminates in the source -- compiled as the upward loop
 * over i = 0, 1, 2. Rust (R-029) and Zig (validator, N42) already read the
 * sign off the update's operator and refuse the mismatch with the
 * "For loop counting up/down ... must use" sentence, which is also what
 * `i--` under `<` gets in every tier. `spec/grammar.md` (For loops: "The
 * comparison direction MUST agree with the update") and
 * `spec/frontend-spec.md` ("... a step whose sign disagrees with the
 * comparison direction" is a compile error in every tier) already state the
 * rule; this gate holds every tier to it.
 *
 * What this proves, per tier:
 *   - `.runar.zig` `while (i < 3) : (i -= 1)`, `while (i <= 3) : (i -= 1)`,
 *     `while (i > 0) : (i += 1)` and `while (i >= 0) : (i += 1)` are refused
 *     with the direction sentence;
 *   - `.runar.java` `i.lt(..); i = i.minus(ONE)`, `i.gt(..); i = i.plus(ONE)`
 *     and `i.gt(..); i = Bigint.ONE.plus(i)` (the `1 + i` spelling) are
 *     refused with the direction sentence;
 *   - controls: the matching-direction assignment spellings on both surfaces
 *     still compile, to ONE hex across all seven tiers, and that hex equals
 *     the `.runar.ts` `i++` / `i--` loop over the same iterator values. The
 *     body adds the iterator, so a wrong start or step would change the hex.
 * What it does NOT prove:
 *   - EXECUTION: this is a compile-time refusal; no script is produced for a
 *     refused loop. The controls are compared by hex, not run on a VM;
 *   - the `.runar.go` surface: `i -= 1` there is a parse error in the Zig
 *     tier and `i = i - 1` is a parse error in four tiers (a separate parser
 *     split), so it cannot be gated with one sentence across seven tiers. It
 *     goes through the same shape extraction as the two surfaces gated here;
 *   - `.runar.ts` / `.runar.sol`: their parsers refuse assignment-form
 *     updates outright in every tier, so the defect is unreachable there;
 *   - `--ir` input: an ANF `loop` node carries its own step and never reaches
 *     this rule.
 */

const TIERS = buildSourceTiers();
const TMP = mkdtempSync(join(tmpdir(), 'f0053-'));
let n = 0;

function write(text: string, fileName: string): string {
  const dir = mkdtempSync(join(TMP, `c${n++}-`));
  const path = join(dir, fileName);
  writeFileSync(path, text);
  return path;
}

const zig = (init: string, header: string) => `const runar = @import("runar");

pub const P = struct {
    pub const Contract = runar.SmartContract;

    want: i64,

    pub fn init(want: i64) P {
        return .{ .want = want };
    }

    pub fn verify(self: *const P) void {
        var sum: i64 = 0;
        var i: i64 = ${init};
        while ${header} {
            sum = sum + i;
        }
        runar.assert(sum == self.want);
    }
};
`;

const java = (header: string) => `package p;

import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.Bigint;

import static runar.lang.Builtins.assertThat;

class P extends SmartContract {

    @Readonly Bigint want;

    P(Bigint want) {
        super(want);
        this.want = want;
    }

    @Public
    void verify() {
        Bigint sum = Bigint.ZERO;
        for (${header}) {
            sum = sum.plus(i);
        }
        assertThat(sum.eq(this.want));
    }
}
`;

const ts = (header: string) => `import { SmartContract, assert } from 'runar-lang';

class P extends SmartContract {
  readonly want: bigint;

  constructor(want: bigint) {
    super(want);
    this.want = want;
  }

  public verify(): void {
    let sum: bigint = 0n;
    for (${header}) {
      sum = sum + i;
    }
    assert(sum === this.want);
  }
}
`;

const BAD: { name: string; text: string; fileName: string }[] = [
  // CL-BUG-069's LpZ probe: non-terminating in the source.
  { name: 'zig: while (i < 3) : (i -= 1)', text: zig('0', '(i < 3) : (i -= 1)'), fileName: 'P.runar.zig' },
  { name: 'zig: while (i <= 3) : (i -= 1)', text: zig('0', '(i <= 3) : (i -= 1)'), fileName: 'P.runar.zig' },
  { name: 'zig: while (i > 0) : (i += 1)', text: zig('5', '(i > 0) : (i += 1)'), fileName: 'P.runar.zig' },
  { name: 'zig: while (i >= 0) : (i += 1)', text: zig('5', '(i >= 0) : (i += 1)'), fileName: 'P.runar.zig' },
  {
    name: 'java: i.lt(3); i = i.minus(ONE)',
    text: java('Bigint i = Bigint.ZERO; i.lt(Bigint.of(3)); i = i.minus(Bigint.ONE)'),
    fileName: 'P.runar.java',
  },
  {
    name: 'java: i.gt(0); i = i.plus(ONE)',
    text: java('Bigint i = Bigint.of(5); i.gt(Bigint.ZERO); i = i.plus(Bigint.ONE)'),
    fileName: 'P.runar.java',
  },
  {
    name: 'java: i.gt(0); i = Bigint.ONE.plus(i)',
    text: java('Bigint i = Bigint.of(5); i.gt(Bigint.ZERO); i = Bigint.ONE.plus(i)'),
    fileName: 'P.runar.java',
  },
];

// Each control is paired with the `.runar.ts` `i++` / `i--` loop over the
// same iterator values; all fourteen compiles must give one hex.
const GOOD: { name: string; text: string; fileName: string; reference: string }[] = [
  {
    name: 'zig: while (i < 3) : (i += 1)',
    text: zig('0', '(i < 3) : (i += 1)'),
    fileName: 'P.runar.zig',
    reference: ts('let i = 0n; i < 3n; i++'),
  },
  {
    name: 'zig: while (i > 0) : (i -= 1)',
    text: zig('5', '(i > 0) : (i -= 1)'),
    fileName: 'P.runar.zig',
    reference: ts('let i = 5n; i > 0n; i--'),
  },
  {
    name: 'zig: while (i >= 1) : (i -= 1)',
    text: zig('5', '(i >= 1) : (i -= 1)'),
    fileName: 'P.runar.zig',
    reference: ts('let i = 5n; i >= 1n; i--'),
  },
  {
    name: 'java: i.gt(0); i = i.minus(ONE)',
    text: java('Bigint i = Bigint.of(5); i.gt(Bigint.ZERO); i = i.minus(Bigint.ONE)'),
    fileName: 'P.runar.java',
    reference: ts('let i = 5n; i > 0n; i--'),
  },
  {
    name: 'java: i.lt(3); i = Bigint.ONE.plus(i)',
    text: java('Bigint i = Bigint.ZERO; i.lt(Bigint.of(3)); i = Bigint.ONE.plus(i)'),
    fileName: 'P.runar.java',
    reference: ts('let i = 0n; i < 3n; i++'),
  },
];

// Rust prints the operator as `'Lt'`/`'Gt'`, so stop before `(got`.
const SENTENCE = /For loop counting (up \(i\+\+\) must use '<' or '<='|down \(i--\) must use '>' or '>=')/;

describe('F-0053: a loop update whose direction disagrees with the condition is refused by every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of BAD) {
    it(`refused: ${c.name}`, () => {
      const path = write(c.text, c.fileName);
      const got: Record<string, string> = {};
      for (const tier of TIERS) {
        const r = judge(tier, path);
        got[tier.id] =
          r.verdict === 'rejected'
            ? SENTENCE.test(r.diag)
              ? 'rejected'
              : `rejected with wrong diagnostic: ${r.diag.slice(0, 200)}`
            : 'ACCEPTED';
      }
      expect(got).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'rejected'])));
    }, 900_000);
  }

  for (const c of GOOD) {
    it(`accepted with the i++/i-- hex: ${c.name}`, () => {
      const path = write(c.text, c.fileName);
      const ref = write(c.reference, 'P.runar.ts');
      const hexes = new Set<string>();
      for (const tier of TIERS) {
        for (const p of [path, ref]) {
          const hex = compileHex(tier, p);
          expect(hex.length, `${tier.id} produced no hex for ${p}`).toBeGreaterThan(0);
          hexes.add(hex);
        }
      }
      expect(hexes.size, 'every tier, both spellings, one hex').toBe(1);
    }, 900_000);
  }
});
