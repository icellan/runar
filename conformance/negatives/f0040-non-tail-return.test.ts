import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge } from './tier-harness.js';

/**
 * F-0040 — a `return` in a private helper that is not the last statement
 * executed on its path is refused by every tier, on every surface.
 *
 * The defect: every tier's ANF lowerer gives a helper the value of its LAST
 * lowered binding. One early-exit shape is rewritten: an `if` with no else
 * whose then-arm ends in a `return`, followed by more statements (the rest
 * becomes the else-arm). Any other non-tail `return` is not an exit. The
 * statements after it still run and the last `return` wins, so the audit's
 *
 *   private helper(x: bigint): bigint {
 *     if (x > 0n) { if (x > 5n) { return 5n; } }
 *     return 0n;
 *   }
 *
 * compiled, byte-identically in all seven tiers, to a helper that is always 0.
 * Written as a guard (`return false` / `return true`) the public method that
 * asserts it is spendable by anyone.
 *
 * The fix is one rule in every tier's type checker (beside N-511, so it is
 * reported together with the other per-method errors), with one sentence. It
 * emits no opcodes. No early exit was implemented.
 *
 * The rule: a `return` is legal only
 *   - as the last statement of the method;
 *   - as the last statement of an arm of an `if` that is itself last;
 *   - in the guard form `if (c) { ...; return x; } rest` (no else, then-arm
 *     ends in a return or in an if/else whose arms both do), where the `if`
 *     and `rest` are themselves in such a position.
 * A `return` in a loop body, in any other `if`, or followed by another
 * statement is refused.
 *
 * What this proves, on all nine surfaces and all seven tiers:
 *   - the four trigger shapes (GUARD, FO1, LOOP, DEAD below) are refused with
 *     the shared sentence, naming the helper;
 *   - the four control shapes (tail return, if/else, guard-then-return,
 *     guard nested in a guard) are accepted, and every tier emits one script
 *     per surface whose SHA-256 equals the one measured before the change.
 *   - a guard with an explicit empty `else {}` (.runar.ts): refused by the two
 *     tiers that mis-lowered it (ts, rust), guard script in the other five.
 *
 * What it does NOT prove:
 *   - that the accepted shapes execute with early-exit semantics: see
 *     packages/runar-testing/src/__tests__/f0040-helper-return-differential.test.ts
 *     (TS tier, real interpreter, generated bodies);
 *   - that a refused helper could not have been compiled correctly: no early
 *     exit was implemented, the author has to restructure;
 *   - the `--ir` input path: a hand-written ANF program has no `return`.
 */

/** The whole sentence, so a tier that truncates or rewords it fails. */
const DIAG =
  /Method '_?helper': this `return` is not the last statement executed on its path\. Rúnar has no early exit, so the statements after it would still run and a later `return` would replace its value\. A `return` may only end the method, end an arm of a trailing if\/else, or end the then-arm of a guard `if \(c\) \{ \.\.\. return x; \}` with no else that is itself in such a position\. It may not appear in a loop body\. Restructure the helper as an if\/else\./;

type Trigger = 'guard' | 'fo1' | 'loop' | 'dead';
type Control = 'plain' | 'ifelse' | 'early' | 'nested';
const TRIGGERS: Trigger[] = ['guard', 'fo1', 'loop', 'dead'];
const CONTROLS: Control[] = ['plain', 'ifelse', 'early', 'nested'];

interface Surface {
  ext: string;
  body: Record<Trigger | Control, string>;
  src: (body: string) => string;
}

const SURFACES: Surface[] = [
  {
    ext: 'ts',
    body: {
      guard: 'if (x > 0n) { if (x > 5n) { return 5n; } } return 0n;',
      fo1: 'let r: bigint = 0n; if (x > 0n) { return 1n; } else { r = 2n; } return r;',
      loop: 'for (let i: bigint = 0n; i < 2n; i++) { if (x > i) { return 1n; } } return 0n;',
      dead: 'if (x > 0n) { return 1n; } else { return 2n; } return 3n;',
      plain: 'return x;',
      ifelse: 'if (x > 0n) { return x; } else { return 0n; }',
      early: 'if (x > 0n) { return x; } return 0n;',
      nested: 'if (x > 0n) { if (x > 5n) { return 5n; } return x; } return 0n;',
    },
    src: (b) => `import { SmartContract, assert } from 'runar-lang';
class Probe extends SmartContract {
  readonly target: bigint;
  constructor(target: bigint) { super(target); this.target = target; }
  private helper(x: bigint): bigint { ${b} }
  public verify(a: bigint): void {
    assert(this.helper(a) === this.target);
  }
}
`,
  },
  {
    ext: 'sol',
    body: {
      guard: 'if (x > 0) { if (x > 5) { return 5; } } return 0;',
      fo1: 'int r = 0; if (x > 0) { return 1; } else { r = 2; } return r;',
      loop: 'for (int i = 0; i < 2; i++) { if (x > i) { return 1; } } return 0;',
      dead: 'if (x > 0) { return 1; } else { return 2; } return 3;',
      plain: 'return x;',
      ifelse: 'if (x > 0) { return x; } else { return 0; }',
      early: 'if (x > 0) { return x; } return 0;',
      nested: 'if (x > 0) { if (x > 5) { return 5; } return x; } return 0;',
    },
    src: (b) => `pragma runar ^0.1.0;
contract Probe is SmartContract {
    int immutable target;
    constructor(int _target) { target = _target; }
    function helper(int x) private returns (int) { ${b} }
    function verify(int a) public {
        require(this.helper(a) == target);
    }
}
`,
  },
  {
    ext: 'move',
    body: {
      guard: 'if (x > 0) { if (x > 5) { return 5; }; }; return 0;',
      fo1: 'let r: Int = 0; if (x > 0) { return 1; } else { r = 2; }; return r;',
      loop: 'let i: Int = 0; while (i < 2) { if (x > i) { return 1; }; i = i + 1; }; return 0;',
      dead: 'if (x > 0) { return 1; } else { return 2; }; return 3;',
      plain: 'return x;',
      ifelse: 'if (x > 0) { return x; } else { return 0; };',
      early: 'if (x > 0) { return x; }; return 0;',
      nested: 'if (x > 0) { if (x > 5) { return 5; }; return x; }; return 0;',
    },
    src: (b) => `module Probe {
    use runar::types::{Int};
    struct Probe { target: Int, }
    fun helper(x: Int): Int { ${b} }
    public fun verify(contract: &Probe, a: Int) {
        assert_eq!(helper(a), contract.target);
    }
}
`,
  },
  {
    ext: 'go',
    body: {
      guard: 'if x > 0 {\n\t\tif x > 5 {\n\t\t\treturn 5\n\t\t}\n\t}\n\treturn 0',
      fo1: 'r := runar.Int(0)\n\tif x > 0 {\n\t\treturn 1\n\t} else {\n\t\tr = 2\n\t}\n\treturn r',
      loop: 'for i := runar.Int(0); i < 2; i++ {\n\t\tif x > i {\n\t\t\treturn 1\n\t\t}\n\t}\n\treturn 0',
      dead: 'if x > 0 {\n\t\treturn 1\n\t} else {\n\t\treturn 2\n\t}\n\treturn 3',
      plain: 'return x',
      ifelse: 'if x > 0 {\n\t\treturn x\n\t} else {\n\t\treturn 0\n\t}',
      early: 'if x > 0 {\n\t\treturn x\n\t}\n\treturn 0',
      nested: 'if x > 0 {\n\t\tif x > 5 {\n\t\t\treturn 5\n\t\t}\n\t\treturn x\n\t}\n\treturn 0',
    },
    src: (b) => `package contract

import runar "github.com/icellan/runar/packages/runar-go"

type Probe struct {
	runar.SmartContract
	Target runar.Int \`runar:"readonly"\`
}

func (c *Probe) helper(x runar.Int) runar.Int {
	${b}
}

func (c *Probe) Verify(a runar.Int) {
	runar.Assert(c.helper(a) == c.Target)
}
`,
  },
  {
    ext: 'rs',
    body: {
      guard: 'if x > 0 { if x > 5 { return 5; } } return 0;',
      fo1: 'let mut r: Int = 0; if x > 0 { return 1; } else { r = 2; } return r;',
      loop: 'for i in 0..2 { if x > i { return 1; } } return 0;',
      dead: 'if x > 0 { return 1; } else { return 2; } return 3;',
      plain: 'return x;',
      ifelse: 'if x > 0 { return x; } else { return 0; }',
      early: 'if x > 0 { return x; } return 0;',
      nested: 'if x > 0 { if x > 5 { return 5; } return x; } return 0;',
    },
    src: (b) => `use runar::prelude::*;

#[runar::contract]
struct Probe {
    #[readonly]
    target: Int,
}

impl Probe {
    fn helper(&self, x: Int) -> Int {
        ${b}
    }

    pub fn verify(&self, a: Int) {
        assert!(self.helper(a) == self.target);
    }
}
`,
  },
  {
    ext: 'py',
    body: {
      guard: 'if x > 0:\n            if x > 5:\n                return 5\n        return 0',
      fo1: 'r: Bigint = 0\n        if x > 0:\n            return 1\n        else:\n            r = 2\n        return r',
      loop: 'for i in range(2):\n            if x > i:\n                return 1\n        return 0',
      dead: 'if x > 0:\n            return 1\n        else:\n            return 2\n        return 3',
      plain: 'return x',
      ifelse: 'if x > 0:\n            return x\n        else:\n            return 0',
      early: 'if x > 0:\n            return x\n        return 0',
      nested: 'if x > 0:\n            if x > 5:\n                return 5\n            return x\n        return 0',
    },
    src: (b) => `from runar import SmartContract, Bigint, public, assert_

class Probe(SmartContract):
    target: Bigint

    def __init__(self, target: Bigint):
        super().__init__(target)
        self.target = target

    def _helper(self, x: Bigint) -> Bigint:
        ${b}

    @public
    def verify(self, a: Bigint):
        assert_(self._helper(a) == self.target)
`,
  },
  {
    ext: 'zig',
    body: {
      guard: 'if (x > 0) {\n            if (x > 5) {\n                return 5;\n            }\n        }\n        return 0;',
      fo1: 'var r: i64 = 0;\n        if (x > 0) {\n            return 1;\n        } else {\n            r = 2;\n        }\n        return r;',
      loop: 'var i: i64 = 0;\n        while (i < 2) : (i += 1) {\n            if (x > i) {\n                return 1;\n            }\n        }\n        return 0;',
      dead: 'if (x > 0) {\n            return 1;\n        } else {\n            return 2;\n        }\n        return 3;',
      plain: 'return x;',
      ifelse: 'if (x > 0) {\n            return x;\n        } else {\n            return 0;\n        }',
      early: 'if (x > 0) {\n            return x;\n        }\n        return 0;',
      nested: 'if (x > 0) {\n            if (x > 5) {\n                return 5;\n            }\n            return x;\n        }\n        return 0;',
    },
    src: (b) => `const runar = @import("runar");

pub const Probe = struct {
    pub const Contract = runar.SmartContract;

    target: i64,

    pub fn init(target: i64) Probe {
        return .{ .target = target };
    }

    fn helper(x: i64) i64 {
        ${b}
    }

    pub fn verify(self: *const Probe, a: i64) void {
        runar.assert(helper(a) == self.target);
    }
};
`,
  },
  {
    ext: 'rb',
    body: {
      guard: 'if x > 0\n      if x > 5\n        return 5\n      end\n    end\n    return 0',
      fo1: 'r = 0\n    if x > 0\n      return 1\n    else\n      r = 2\n    end\n    return r',
      loop: 'for i in 0...2\n      if x > i\n        return 1\n      end\n    end\n    return 0',
      dead: 'if x > 0\n      return 1\n    else\n      return 2\n    end\n    return 3',
      plain: 'return x',
      ifelse: 'if x > 0\n      return x\n    else\n      return 0\n    end',
      early: 'if x > 0\n      return x\n    end\n    return 0',
      nested: 'if x > 0\n      if x > 5\n        return 5\n      end\n      return x\n    end\n    return 0',
    },
    src: (b) => `require 'runar'

class Probe < Runar::SmartContract
  prop :target, Bigint

  def initialize(target)
    super(target)
    @target = target
  end

  params x: Bigint
  def helper(x)
    ${b}
  end

  runar_public a: Bigint
  def verify(a)
    assert helper(a) == @target
  end
end
`,
  },
  {
    ext: 'java',
    body: {
      guard: 'if (x.gt(Bigint.ZERO)) { if (x.gt(Bigint.of(5))) { return Bigint.of(5); } } return Bigint.ZERO;',
      fo1: 'Bigint r = Bigint.ZERO; if (x.gt(Bigint.ZERO)) { return Bigint.ONE; } else { r = Bigint.of(2); } return r;',
      loop: 'for (Bigint i = Bigint.ZERO; i.lt(Bigint.of(2)); i = i.plus(Bigint.ONE)) { if (x.gt(i)) { return Bigint.ONE; } } return Bigint.ZERO;',
      dead: 'if (x.gt(Bigint.ZERO)) { return Bigint.ONE; } else { return Bigint.of(2); } return Bigint.of(3);',
      plain: 'return x;',
      ifelse: 'if (x.gt(Bigint.ZERO)) { return x; } else { return Bigint.ZERO; }',
      early: 'if (x.gt(Bigint.ZERO)) { return x; } return Bigint.ZERO;',
      nested: 'if (x.gt(Bigint.ZERO)) { if (x.gt(Bigint.of(5))) { return Bigint.of(5); } return x; } return Bigint.ZERO;',
    },
    src: (b) => `package runar.examples.probe;

import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.Bigint;

import static runar.lang.Builtins.assertThat;

class Probe extends SmartContract {

    @Readonly Bigint target;

    Probe(Bigint target) {
        super(target);
        this.target = target;
    }

    private Bigint helper(Bigint x) {
        ${b}
    }

    @Public
    void verify(Bigint a) {
        assertThat(this.helper(a).eq(this.target));
    }
}
`,
  },
];

/** SHA-256 of the script hex each control compiled to on all seven tiers before the change. */
const PRE_FIX_SHA256: Record<Control, string> = {
  plain: 'dc2b145ead28127d4aa01a70ecda4f057258e845f109b0f6fcd181ea4fc5983d',
  ifelse: 'd076430aad6dfcac83323f112f90343a6ff753d6deebb7623510c90142e6b26b',
  early: 'd076430aad6dfcac83323f112f90343a6ff753d6deebb7623510c90142e6b26b',
  nested: '5fe177f48a9fdabcf3fba8c210f7759c727f22ea2ee053e1af798ef8fc755d3d',
};

const TIERS = buildSourceTiers();
const TMP = mkdtempSync(join(tmpdir(), 'f0040-'));

function write(s: Surface, variant: Trigger | Control): string {
  const dir = mkdtempSync(join(TMP, `${variant}-${s.ext}-`));
  const path = join(dir, `Probe.runar.${s.ext}`);
  writeFileSync(path, s.src(s.body[variant]));
  return path;
}

const lastLine = (s: string) => s.trim().split('\n').pop()!.trim();
const sha256 = (s: string) => createHash('sha256').update(s).digest('hex');

describe('F-0040: a non-tail `return` in a private helper — nine surfaces, seven tiers', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const s of SURFACES) {
    it(`.runar.${s.ext}: non-tail returns refused with the one sentence`, () => {
      const got: Record<string, Record<string, string>> = {};
      const want: Record<string, Record<string, string>> = {};
      for (const v of TRIGGERS) {
        const path = write(s, v);
        got[v] = {};
        want[v] = {};
        for (const tier of TIERS) {
          const r = judge(tier, path);
          want[v][tier.id] = 'refused';
          got[v][tier.id] =
            r.verdict !== 'rejected'
              ? `ACCEPTED: sha256 ${sha256(lastLine(r.diag)).slice(0, 8)}`
              : DIAG.test(r.diag.replace(/\s+/g, ' '))
                ? 'refused'
                : `refused with another diagnostic: ${r.diag.replace(/\s+/g, ' ').slice(-200)}`;
        }
      }
      expect(got).toEqual(want);
    }, 1_800_000);

    it(`.runar.${s.ext}: tail returns keep their pre-fix script`, () => {
      const got: Record<string, Record<string, string>> = {};
      const want: Record<string, Record<string, string>> = {};
      for (const v of CONTROLS) {
        const path = write(s, v);
        got[v] = {};
        want[v] = {};
        for (const tier of TIERS) {
          const r = judge(tier, path);
          want[v][tier.id] = PRE_FIX_SHA256[v];
          got[v][tier.id] =
            r.verdict === 'accepted' ? sha256(lastLine(r.diag)) : `REFUSED: ${r.diag.replace(/\s+/g, ' ').slice(-200)}`;
        }
      }
      expect(got).toEqual(want);
    }, 1_800_000);
  }

  /**
   * The guard rewrite keys on "no else". An explicit empty `else {}` is "no
   * else" to the Go, Python, Zig, Ruby and Java lowerers (R-298), which emit
   * the guard script. The TS and Rust lowerers do not rewrite it: before this
   * change they compiled it last-return-wins (sha256 8e378e06..., helper always
   * 0), a byte divergence no fixture exercised. Each validator mirrors its own
   * lowerer, so TS and Rust now refuse it and the other five keep the correct
   * script. The verdict split is recorded on purpose: closing it means porting
   * R-298 to the TS and Rust lowerers, which moves bytes in those two tiers.
   */
  it('.runar.ts guard with an explicit empty else: refused where it was mis-lowered (ts, rust), guard script elsewhere', () => {
    const s = SURFACES[0]!;
    const dir = mkdtempSync(join(TMP, 'emptyelse-ts-'));
    const path = join(dir, 'Probe.runar.ts');
    writeFileSync(path, s.src('if (x > 0n) { return x; } else {} return 0n;'));
    const got: Record<string, string> = {};
    for (const tier of TIERS) {
      const r = judge(tier, path);
      got[tier.id] =
        r.verdict === 'accepted'
          ? sha256(lastLine(r.diag))
          : DIAG.test(r.diag.replace(/\s+/g, ' '))
            ? 'refused'
            : `refused with another diagnostic: ${r.diag.replace(/\s+/g, ' ').slice(-200)}`;
    }
    const guard = PRE_FIX_SHA256.early;
    expect(got).toEqual({ ts: 'refused', rust: 'refused', go: guard, python: guard, zig: guard, ruby: guard, java: guard });
  }, 900_000);
});
