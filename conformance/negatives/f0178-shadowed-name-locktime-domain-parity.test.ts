import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { compile, lowerToANF } from '../../packages/runar-compiler/src/index.js';
import { parse } from '../../packages/runar-compiler/src/passes/01-parse.js';
import { expandFixedArrays } from '../../packages/runar-compiler/src/passes/03b-expand-fixed-arrays.js';
import { assertIrLocktimeDomain, locktimeDomainMessage } from '../../packages/runar-compiler/src/passes/locktime-domain.js';
import { runStatefulSpend } from '../../packages/runar-testing/src/oracle/real-crypto-execution.js';
import { buildSourceTiers, compileHex, judge, type Tier } from './tier-harness.js';

/**
 * F-0178 (CL-BUG-090) — the D26 source rule resolved a local's taint by NAME,
 * with no block scoping, so a block-scoped local that shadows a parameter
 * lent its locktime taint to the parameter.
 *
 * The defect. D26 refuses a lower-bound compare on extractLocktime that no
 * asserted domain pin covers (consensus reads an nLockTime of 500000000 or
 * more as a Unix timestamp, so a height gate `lt >= H` passes for any such
 * locktime). The source rule gathered every binding of a NAME in the method,
 * order- and scope-blind, and seeded only the tainted parameters. In
 *
 *   assert(y < 500000000n);            // y: the spender's parameter
 *   if (y > 0n) {
 *     const y = extractLocktime(p);    // a NEW y, scoped to the arm
 *     assert(y >= 800000n);            // the gate
 *   }
 *
 * both `y`s were one name with one binding, a direct read, so the assert on
 * the spender's parameter counted as the domain pin. LtShadow (rebuilt below
 * from the audit's description) compiled at HEAD 33dd05877 in ts, rust,
 * python, ruby, java and zig to one script; Go refused only through its IR
 * backstop (the --ir rule sees the lowerer's alpha-renamed `y@1`). Executed
 * on @bsv/sdk Spend at HEAD (stateful form, sequence guard present, spender
 * passing y = 1): nLockTime 1700000000 (a timestamp, final at once) PASSED
 * the 800000 height gate, as 800000 did; 799999 failed. The gate never held.
 * A reassigned parameter had the same hole (`assert(y < 500000000n);
 * y = extractLocktime(p); assert(y >= 800000n);`): the parameter's own value
 * was no binding, so the one recorded binding (the read) made `y` direct.
 *
 * The fix, in every tier's source rule: (1) the body is alpha-renamed as the
 * ANF lowerer renames it (N-046 `declareLocal`: a declaration whose name is
 * already in scope — a parameter, an enclosing or earlier local, a loop
 * variable — gets a fresh name for the rest of its block), so a declaration
 * taints only the uses it actually binds; (2) every method and helper
 * parameter is seeded as a binding at the level its call passes it (NONE for
 * a public method), so a name bound both to a parameter and to a read is
 * DERIVED, never DIRECT.
 *
 * What this proves, per tier, fold ON and fold OFF:
 *   - each shadow shape (if arm, else arm, loop body, nested block, the
 *     parameter asserted after the block, a declaration after the use in the
 *     same block, a shadowed LOCAL, the shape inside a `this.` and a bare
 *     private helper) and the reassigned-parameter shapes (public method and
 *     helper) are refused with the shared D26 sentence;
 *   - the controls compile, to one hex across tiers: a genuine pin on the
 *     shadowing local in its own block, an outer pin plus an unrelated inner
 *     shadow, and an outer pin on extractLocktime plus a shadow of a parameter;
 *   - round 2 (review 3d): a local named like a PROPERTY that is pinned by its
 *     bare name (readonly and mutable property, if arm, loop body, pin after
 *     the block, inside a private helper, and on .runar.java/.py/.rs/.rb/
 *     .move) is refused everywhere; the lowerer binds that local as
 *     `<name>@local` (N-016) and the source rule now does too. Control: the
 *     same-name property shadow pinned and gated in its own block compiles to
 *     one hex and, executed, rejects nLockTime 1700000000 and 799999;
 *   - TS: the source verdict equals the --ir rule's verdict on the program's
 *     own lowered ANF for every shadow shape and control;
 *   - executed (TS bytes, @bsv/sdk Spend): the two controls that newly
 *     compile reject a timestamp nLockTime and a height below the gate, and
 *     accept the gate height, so the pin they carry is real.
 * What it does NOT prove:
 *   - the --ir path for a REASSIGNED parameter: the ANF reads it with
 *     `load_param`, which the --ir rule taints only from the call's
 *     argument, so the --ir rule still accepts those two shapes (they are
 *     excluded from the IR-verdict check, and logged in the remediation
 *     report as a separate --ir gap);
 *   - surfaces other than .runar.ts for the parameter/local shapes (the
 *     renaming runs on the shared AST); the property shadow is also checked
 *     on .runar.java/.py/.rs/.rb/.move;
 *   - .runar.sol property shadow: the TS tier's Solidity parser resolves a
 *     bare name to the PROPERTY in every statement of a block after the first
 *     (`resolvePropertyAccess` gives each statement of an if/loop block its
 *     own copy of the shadowing set), so TS compiles a different program
 *     there. That is a separate parser defect (logged), not this rule;
 *   - execution of the other six tiers' bytes beyond their equality with the
 *     executed TS bytes;
 *   - that accepted tracked programs keep their bytes (measured by a sweep
 *     recorded in the remediation report).
 */

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0178-'));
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

/** The audit probe LtShadow, rebuilt from its description. */
const LT_SHADOW = `import { SmartContract, assert, checkPreimage, extractLocktime, extractSequence } from 'runar-lang';
import type { SigHashPreimage } from 'runar-lang';

class LtShadow extends SmartContract {
  constructor() {
    super();
  }

  public unlock(p: SigHashPreimage, y: bigint) {
    assert(checkPreimage(p));
    assert(y < 500000000n);
    if (y > 0n) {
      const y = extractLocktime(p);
      assert(y >= 800000n);
    }
    assert(extractSequence(p) !== 0xffffffffn);
  }
}
`;

/** Stateful probe: `body` is bump(y)'s body before the state update. */
const st = (body: string, helpers = '') => `import { StatefulSmartContract, assert, extractLocktime, extractSequence } from 'runar-lang';
import type { SigHashPreimage } from 'runar-lang';

class Probe extends StatefulSmartContract {
  count: bigint;

  constructor(count: bigint) {
    super(count);
    this.count = count;
  }
${helpers}
  public bump(y: bigint) {
    assert(extractSequence(this.txPreimage) !== 0xffffffffn);
${body}
    this.count = this.count + 1n;
  }
}
`;
const LT = 'extractLocktime(this.txPreimage)';
const SHADOW_HELPER = `
  private g(y: bigint): boolean {
    assert(y < 500000000n);
    if (y > 0n) {
      const y = ${LT};
      assert(y >= 800000n);
    }
    return true;
  }
`;
const REASSIGN_HELPER = `
  private g(y: bigint): boolean {
    assert(y < 500000000n);
    y = ${LT};
    assert(y >= 800000n);
    return true;
  }
`;

interface Case { name: string; text: string; method: string; ir: boolean; file?: string }

/**
 * Round 2 (review 3d): a local named like a PROPERTY. A bare `h` that is no
 * parameter or local reads the property (`load_prop h`); the lowerer binds a
 * local `h` as `h@local` (N-016 `localName`). The source rule kept the local
 * as `h`, so its one binding (a read) tainted the bare property read and an
 * assert on the PROPERTY counted as the domain pin.
 */
const pst = (body: string, helpers = '', mutable = false) =>
  st(body, helpers)
    .replace('  count: bigint;\n', `  ${mutable ? '' : 'readonly '}h: bigint;\n  count: bigint;\n`)
    .replace('constructor(count: bigint) {\n    super(count);\n    this.count = count;', 'constructor(h: bigint, count: bigint) {\n    super(h, count);\n    this.h = h;\n    this.count = count;');
const PROP_HELPER = `
  private g(y: bigint): boolean {
    assert(h < 500000000n);
    if (y > 0n) {
      const h = ${LT};
      assert(h >= 800000n);
    }
    return true;
  }
`;
/** Auction-derived surface programs (review 3d): `deadline` is a property, pinned by its bare name. */
const PROP_JAVA = "package runar.examples.probe;\n\nimport runar.lang.StatefulSmartContract;\nimport runar.lang.annotations.Public;\nimport runar.lang.annotations.Readonly;\nimport runar.lang.types.Bigint;\nimport runar.lang.types.PubKey;\nimport runar.lang.types.Sig;\n\nimport static runar.lang.Builtins.assertThat;\nimport static runar.lang.Builtins.checkSig;\nimport static runar.lang.Builtins.extractLocktime;\nimport static runar.lang.Builtins.extractSequence;\n\nclass PropShadowJ extends StatefulSmartContract {\n    @Readonly PubKey auctioneer;\n    @Readonly Bigint deadline;\n\n    PropShadowJ(PubKey auctioneer, Bigint deadline) {\n        super(auctioneer, deadline);\n        this.auctioneer = auctioneer;\n        this.deadline = deadline;\n    }\n\n    @Public\n    void close(Sig sig, Bigint y) {\n        assertThat(checkSig(sig, this.auctioneer));\n        assertThat(deadline.lt(Bigint.of(500000000L)));\n        if (y.gt(Bigint.of(0L))) {\n            Bigint deadline = Bigint.of(extractLocktime(this.txPreimage));\n            assertThat(deadline.ge(Bigint.of(800000L)));\n        }\n        assertThat(Bigint.of(extractSequence(this.txPreimage)).neq(Bigint.of(4294967295L)));\n    }\n}\n";
const PROP_PY = "from runar import (\n    StatefulSmartContract, PubKey, Sig, Bigint, Readonly,\n    public, assert_, check_sig, extract_locktime, extract_sequence,\n)\n\n\nclass PropShadowP(StatefulSmartContract):\n    auctioneer: Readonly[PubKey]\n    deadline: Readonly[Bigint]\n\n    def __init__(self, auctioneer: PubKey, deadline: Bigint):\n        super().__init__(auctioneer, deadline)\n        self.auctioneer = auctioneer\n        self.deadline = deadline\n\n    @public\n    def close(self, sig: Sig, y: Bigint):\n        assert_(check_sig(sig, self.auctioneer))\n        assert_(deadline < 500000000)\n        if y > 0:\n            deadline = extract_locktime(self.tx_preimage)\n            assert_(deadline >= 800000)\n        assert_(extract_sequence(self.tx_preimage) != 4294967295)\n";
const PROP_RB = "require 'runar'\n\nclass PropShadowB < Runar::StatefulSmartContract\n  prop :auctioneer, PubKey, readonly: true\n  prop :deadline, Bigint, readonly: true\n\n  def initialize(auctioneer, deadline)\n    super(auctioneer, deadline)\n    @auctioneer = auctioneer\n    @deadline = deadline\n  end\n\n  runar_public sig: Sig, y: Bigint\n  def close(sig, y)\n    assert check_sig(sig, @auctioneer)\n    assert deadline < 500000000\n    if y > 0\n      deadline = extract_locktime(@tx_preimage)\n      assert deadline >= 800000\n    end\n    assert extract_sequence(@tx_preimage) != 4294967295\n  end\nend\n";
const PROP_MOVE = "module PropShadowM {\n    use runar::types::{PubKey, Sig};\n    use runar::crypto::{check_sig, extract_locktime, extract_sequence};\n\n    resource struct PropShadowM {\n        auctioneer: PubKey,\n        deadline: bigint,\n    }\n\n    public fun close(contract: &mut PropShadowM, sig: Sig, y: bigint) {\n        assert!(check_sig(sig, contract.auctioneer), 0);\n        assert!(deadline < 500000000, 0);\n        if (y > 0) {\n            let deadline: bigint = extract_locktime(contract.tx_preimage);\n            assert!(deadline >= 800000, 0);\n        };\n        assert!(extract_sequence(contract.tx_preimage) != 4294967295, 0);\n    }\n}\n";
const PROP_RS = "use runar::prelude::*;\n\n#[runar::contract]\npub struct PropShadowR {\n    #[readonly]\n    pub auctioneer: PubKey,\n    #[readonly]\n    pub deadline: Bigint,\n    pub count: Bigint,\n    pub tx_preimage: SigHashPreimage,\n}\n\nimpl PropShadowR {\n    pub fn close(&mut self, sig: &Sig, y: Bigint) {\n        assert!(check_sig(sig, &self.auctioneer));\n        assert!(deadline < 500000000);\n        if y > 0 {\n            let deadline = extract_locktime(&self.tx_preimage);\n            assert!(deadline >= 800000);\n        }\n        assert!(extract_sequence(&self.tx_preimage) != 4294967295);\n        self.count = self.count + 1;\n    }\n}\n";

const REFUSED: Case[] = [
  { name: 'LtShadow (audit probe)', text: LT_SHADOW, method: 'unlock', ir: true },
  {
    name: 'shadow in an if arm',
    text: st(`    assert(y < 500000000n);\n    if (y > 0n) {\n      const y = ${LT};\n      assert(y >= 800000n);\n    }`),
    method: 'bump',
    ir: true,
  },
  {
    name: 'shadow in an else arm',
    text: st(`    assert(y < 500000000n);\n    if (y > 0n) {\n      assert(y > 1n);\n    } else {\n      const y = ${LT};\n      assert(y >= 800000n);\n    }`),
    method: 'bump',
    ir: true,
  },
  {
    name: 'shadow in a loop body',
    text: st(`    assert(y < 500000000n);\n    for (let i = 0n; i < 2n; i++) {\n      const y = ${LT};\n      assert(y >= 800000n);\n    }`),
    method: 'bump',
    ir: true,
  },
  {
    name: 'shadow in a nested block',
    text: st(`    assert(y < 500000000n);\n    if (y > 0n) {\n      if (y > 1n) {\n        const y = ${LT};\n        assert(y >= 800000n);\n      }\n    }`),
    method: 'bump',
    ir: true,
  },
  {
    name: 'parameter asserted after the shadowing block',
    text: st(`    if (y > 0n) {\n      const y = ${LT};\n      assert(y >= 800000n);\n    }\n    assert(y < 500000000n);`),
    method: 'bump',
    ir: true,
  },
  {
    name: 'declaration after the use in the same block',
    text: st(`    if (y > 0n) {\n      assert(y < 500000000n);\n      const y = ${LT};\n      assert(y >= 800000n);\n    }`),
    method: 'bump',
    ir: true,
  },
  {
    name: 'shadowed local',
    text: st(`    const t = y + 1n;\n    assert(t < 500000000n);\n    if (y > 0n) {\n      const t = ${LT};\n      assert(t >= 800000n);\n    }`),
    method: 'bump',
    ir: true,
  },
  {
    name: 'shadow inside a this. helper',
    text: st('    assert(this.g(y));', SHADOW_HELPER),
    method: 'bump',
    ir: true,
  },
  {
    name: 'shadow inside a bare helper',
    text: st('    assert(g(y));', SHADOW_HELPER),
    method: 'bump',
    ir: true,
  },
  {
    name: 'property shadow: readonly property pinned by its bare name',
    text: pst(`    assert(h < 500000000n);\n    if (y > 0n) {\n      const h = ${LT};\n      assert(h >= 800000n);\n    }`),
    method: 'bump',
    ir: true,
  },
  {
    name: 'property shadow: mutable property',
    text: pst(`    assert(h < 500000000n);\n    if (y > 0n) {\n      const h = ${LT};\n      assert(h >= 800000n);\n    }`, '', true),
    method: 'bump',
    ir: true,
  },
  {
    name: 'property shadow: in a loop body',
    text: pst(`    assert(h < 500000000n);\n    for (let i = 0n; i < 2n; i++) {\n      const h = ${LT};\n      assert(h >= 800000n);\n    }`),
    method: 'bump',
    ir: true,
  },
  {
    name: 'property shadow: pin after the shadowing block',
    text: pst(`    if (y > 0n) {\n      const h = ${LT};\n      assert(h >= 800000n);\n    }\n    assert(h < 500000000n);`),
    method: 'bump',
    ir: true,
  },
  {
    name: 'property shadow: inside a private helper',
    text: pst('    assert(this.g(y));', PROP_HELPER),
    method: 'bump',
    ir: true,
  },
  { name: 'property shadow: .runar.java', text: PROP_JAVA, method: 'close', ir: true, file: 'PropShadowJ.runar.java' },
  { name: 'property shadow: .runar.py', text: PROP_PY, method: 'close', ir: true, file: 'PropShadowP.runar.py' },
  { name: 'property shadow: .runar.rs', text: PROP_RS, method: 'close', ir: true, file: 'PropShadowR.runar.rs' },
  { name: 'property shadow: .runar.rb', text: PROP_RB, method: 'close', ir: true, file: 'PropShadowB.runar.rb' },
  { name: 'property shadow: .runar.move', text: PROP_MOVE, method: 'close', ir: true, file: 'PropShadowM.runar.move' },
  {
    name: 'reassigned parameter',
    text: st(`    assert(y < 500000000n);\n    y = ${LT};\n    assert(y >= 800000n);`),
    method: 'bump',
    ir: false,
  },
  {
    name: 'reassigned helper parameter',
    text: st('    assert(this.g(y));', REASSIGN_HELPER),
    method: 'bump',
    ir: false,
  },
];

/** Controls: a real pin on every gated path. The first two were refused at HEAD (scope-blind merge). */
const PIN_SAME_BLOCK = st(`    if (y > 0n) {\n      const y = ${LT};\n      assert(y < 500000000n);\n      assert(y >= 800000n);\n    }`);
const OUTER_PIN_INNER_SHADOW = st(`    const t = ${LT};\n    assert(t < 500000000n);\n    if (y > 0n) {\n      const t = y + 1n;\n      assert(t > 1n);\n    }\n    assert(t >= 800000n);`);
const OUTER_PIN_PARAM_SHADOW = st(`    assert(${LT} < 500000000n);\n    if (y > 0n) {\n      const y = ${LT};\n      assert(y >= 800000n);\n    }`);
const ACCEPTED: Case[] = [
  { name: 'pin on the shadowing local in its own block', text: PIN_SAME_BLOCK, method: 'bump', ir: true },
  { name: 'outer pin plus an unrelated inner shadow', text: OUTER_PIN_INNER_SHADOW, method: 'bump', ir: true },
  { name: 'outer pin plus a shadow of a parameter', text: OUTER_PIN_PARAM_SHADOW, method: 'bump', ir: true },
  {
    name: 'property shadow pinned and gated in its own block',
    text: pst(`    if (y > 0n) {\n      const h = ${LT};\n      assert(h < 500000000n);\n      assert(h >= 800000n);\n    }`),
    method: 'bump',
    ir: true,
  },
];

/** TS --ir verdict on the program's own lowered ANF (no source checks). */
function irRefuses(text: string, fileName: string): boolean {
  const parsed = parse(text, fileName);
  if (!parsed.contract) throw new Error(parsed.errors.map((e) => e.message).join('; '));
  const expanded = expandFixedArrays(parsed.contract);
  try {
    assertIrLocktimeDomain(lowerToANF(expanded.contract));
    return false;
  } catch (e) {
    if (String(e).includes('without pinning the locktime domain')) return true;
    throw e;
  }
}

describe('F-0178: D26 resolves a shadowed name to the declaration that binds it', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  it('TS compile() of LtShadow reports the D26 error', () => {
    const r = compile(LT_SHADOW, { fileName: 'LtShadow.runar.ts' });
    expect(r.success).toBe(false);
    expect(r.diagnostics.map((d) => d.message)).toContain(locktimeDomainMessage('unlock'));
  });

  for (const c of [...REFUSED, ...ACCEPTED]) {
    if (!c.ir) continue;
    it(`TS source verdict == --ir verdict: ${c.name}`, () => {
      const file = c.file ?? 'Probe.runar.ts';
      const src = compile(c.text, { fileName: file });
      const srcRefuses = src.diagnostics.some((d) => d.message === locktimeDomainMessage(c.method));
      expect(srcRefuses).toBe(irRefuses(c.text, file));
    });
  }

  for (const c of REFUSED) {
    it(`refused: ${c.name}`, () => {
      const path = write(c.text, c.file ?? (c.name.startsWith('LtShadow') ? 'LtShadow.runar.ts' : 'Probe.runar.ts'));
      const want = locktimeDomainMessage(c.method);
      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const tier of TIERS) {
        for (const off of [false, true]) {
          const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
          expected[key] = 'rejected';
          const r = judge(off ? foldOff(tier) : tier, path);
          got[key] =
            r.verdict === 'rejected'
              ? r.diag.includes(want)
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
              : 'ACCEPTED';
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  for (const c of ACCEPTED) {
    it(`accepted with one hex: ${c.name}`, () => {
      const path = write(c.text, 'Probe.runar.ts');
      for (const off of [false, true]) {
        const hexes = new Set<string>();
        for (const tier of TIERS) hexes.add(compileHex(off ? foldOff(tier) : tier, path));
        expect(hexes.size, `all tiers agree (fold ${off ? 'off' : 'on'})`).toBe(1);
      }
    }, 900_000);
  }

  // The two controls the fix newly accepts carry a real pin: executed, a
  // timestamp nLockTime and a height below the gate are rejected, the gate
  // height is accepted (non-final sequence, so the locktime is enforced).
  for (const [name, text, constructorArgs] of [
    ['pin on the shadowing local in its own block', PIN_SAME_BLOCK, [0n]],
    ['outer pin plus an unrelated inner shadow', OUTER_PIN_INNER_SHADOW, [0n]],
    ['property shadow pinned and gated in its own block', ACCEPTED[3]!.text, [1n, 0n]],
  ] as const) {
    for (const [lockTime, want] of [
      [800000, true],
      [799999, false],
      [1700000000, false],
    ] as const) {
      it(`executed: ${name}, nLockTime ${lockTime} ${want ? 'accepted' : 'rejected'}`, async () => {
        const r = await runStatefulSpend({
          source: text,
          fileName: 'Probe.runar.ts',
          method: 'bump',
          args: [1n],
          constructorArgs: [...constructorArgs],
          signerKey: 'alice',
          lockTime,
          sequence: 0xfffffffe,
        });
        expect(r.reachedEngine, r.vmError).toBe(true);
        expect(r.vmAccepted, r.vmError).toBe(want);
      }, 300_000);
    }
  }
});
