import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { LockingScript, UnlockingScript } from '@bsv/sdk';
import {
  CONSENSUS_SPEND_CONTEXT,
  newConsensusSpend,
} from '../../packages/runar-testing/src/consensus-spend.js';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

/**
 * F-0428 (CL-BUG-161) — a `.runar.py` / `.runar.rb` `for` loop whose
 * variable already names a parameter or a local of the method is refused by
 * every tier, with one shared sentence.
 *
 * Python and Ruby leave the last iterated value bound after a `for` loop.
 * Rúnar scopes the loop variable to the unrolled body, so in
 *
 *   def m(self, k: Bigint):
 *       i = 7
 *       for i in range(3):
 *           assert_(i < 5)
 *       assert_(i == k)
 *
 * CPython needs k = 2, while all seven tiers emitted ONE script
 * (`PRE_FIX_LOCAL_HEX`) that reads the pre-loop `i` and accepts k = 7 only.
 * With a PARAMETER as the loop variable, the reads after the loop saw the
 * caller's argument instead of the last iterated value. Byte parity could not
 * see it: every tier agreed on the wrong script. The fix refuses the shape in
 * the fourteen py/rb surface parsers (the F-0035 precedent: refuse, do not
 * re-lower); it emits no opcodes and moves no bytes.
 *
 * What this proves, per tier, fold ON and fold OFF:
 *   - each TRIGGER is refused with the shared sentence, and on the `.runar.py`
 *     surface (where every tier locates the diagnostic) at the loop
 *     variable's `line:column` (1-based line, 0-based column). On `.runar.rb`
 *     the Rust and Python tiers' Ruby parsers report without a location (as
 *     for F-0035), so only the sentence is pinned there;
 *   - the pinned pre-fix scripts execute on `@bsv/sdk` Spend under consensus
 *     rules and contradict the source: the local shape accepts k = 7 and
 *     rejects k = 2, the parameter shape rejects every argument but 2 while
 *     the source accepts every argument;
 *   - controls compile to one hex across the seven tiers (equal to the hex
 *     measured before the change with fold ON) and execute as the source: two
 *     sequential loops reusing one variable name, and a fresh `i = 5` after
 *     the loop;
 *   - a read of the loop variable after the loop with no earlier binding
 *     stays refused (by the type checker's "Undefined variable", already
 *     before this change).
 *
 * Round 2 (review): a loop variable named like a contract PROPERTY. On both
 * surfaces a bare name that is not a local or a parameter reads the property,
 * so after `for z in range(3)` a bare `z` read the property: every tier
 * emitted `PRE_FIX_PROPERTY_HEX`, which with z = 9 spliced into the
 * constructor slot accepts k = 9 and rejects k = 2 (CPython and native Ruby:
 * the opposite). The loop is now refused with the same sentence, checked
 * against the full property list once the class is parsed, so a property
 * declared after the method counts too. Controls: the property read
 * explicitly (`self.z` / `@z`) after a loop over another name.
 *
 * KNOWN OVER-REFUSAL, recorded on purpose: a nested loop reusing the outer
 * loop's name (`NESTED`) whose body never reads the outer value after the
 * inner loop. CPython and the pre-fix script agree on it, so refusing it loses
 * a correct program; telling it apart needs a liveness analysis in fourteen
 * parsers.
 * Likewise a `.runar.py` loop variable named like a property whose later
 * reads all go through `self.<name>` (round 2): refused although correct.
 *
 * What it does NOT prove:
 *   - that these programs compile correctly: they are refused. The reviewer's
 *     alternative remediation (assign the final iterated value to the outer
 *     binding) is NOT implemented;
 *   - stateful contracts, constructors' loops or `--ir` inputs;
 *   - the other surfaces: `.runar.ts/.sol/.move/.go/.rs/.zig/.java` loops are
 *     block-scoped in their own languages, which is what Rúnar compiles.
 *
 * Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
 * rebuilt from this source (CI pins Zig 0.16.0).
 */

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

/** The method body starts on line 9 (py) / line 10 (rb). */
function py(body: string, params = 'k: Bigint', extra = ''): string {
  const lines = body.split('\n').map((l) => `        ${l}`).join('\n');
  return `from runar import SmartContract, Bigint, public, assert_

class Lv(SmartContract):
    def __init__(self):
        super().__init__()

    @public
    def m(self, ${params}):
${lines}
${extra}`;
}

function rb(body: string, params = 'k: Bigint', names = 'k', extra = ''): string {
  const lines = body.split('\n').map((l) => `    ${l}`).join('\n');
  return `require 'runar'

class Lv < Runar::SmartContract
  def initialize
    super()
  end

  runar_public ${params}
  def m(${names})
${lines}
  end
${extra}end
`;
}

const DIAG = (name: string) =>
  `for-loop variable '${name}' already names a parameter or local variable of this method, or a property of the contract: `
  + 'Python and Ruby keep the last iterated value in it after the loop, but Rúnar scopes the loop variable '
  + 'to the loop body, so a read after the loop would see the old value. '
  + 'Give the loop variable a name of its own.';

/** Tiers whose `.runar.rb` parser reports this refusal without a location. */
const RB_UNLOCATED = new Set(['rust', 'python']);

interface Trigger {
  name: string;
  file: string;
  text: string;
  /** Loop variable as written. */
  v: string;
  /** `line:column` of the loop variable. */
  at: string;
}

const TRIGGERS: Trigger[] = [
  {
    name: '.runar.py local then loop, read after (audit probe PL1 shape)',
    file: 'Lv.runar.py',
    text: py('i = 7\nfor i in range(3):\n    assert_(i < 5)\nassert_(i == k)'),
    v: 'i',
    at: '10:12',
  },
  {
    name: '.runar.rb local then loop, read after',
    file: 'Lv.runar.rb',
    text: rb('i = 7\nfor i in 0...3\n  assert i < 5\nend\nassert i == k'),
    v: 'i',
    at: '11:8',
  },
  {
    name: '.runar.py parameter as the loop variable',
    file: 'Lv.runar.py',
    text: py('for i in range(3):\n    assert_(i < 5)\nassert_(i == 2)', 'i: Bigint'),
    v: 'i',
    at: '9:12',
  },
  {
    name: '.runar.rb parameter as the loop variable',
    file: 'Lv.runar.rb',
    text: rb('for i in 0...3\n  assert i < 5\nend\nassert i == 2', 'i: Bigint', 'i'),
    v: 'i',
    at: '10:8',
  },
  {
    name: '.runar.py countdown range(5, 1, -1) over a local',
    file: 'Lv.runar.py',
    text: py('i = 7\nfor i in range(5, 1, -1):\n    assert_(i > 0)\nassert_(i == k)'),
    v: 'i',
    at: '10:12',
  },
  {
    name: '.runar.rb downto over a local',
    file: 'Lv.runar.rb',
    text: rb('i = 7\nfor i in 5.downto(2)\n  assert i > 0\nend\nassert i == k'),
    v: 'i',
    at: '11:8',
  },
  {
    name: '.runar.py snake_case local',
    file: 'Lv.runar.py',
    text: py('my_idx = 7\nfor my_idx in range(3):\n    assert_(my_idx < 5)\nassert_(my_idx == k)'),
    v: 'my_idx',
    at: '10:12',
  },
  {
    name: '.runar.rb snake_case local',
    file: 'Lv.runar.rb',
    text: rb('my_idx = 7\nfor my_idx in 0...3\n  assert my_idx < 5\nend\nassert my_idx == k'),
    v: 'my_idx',
    at: '11:8',
  },
  {
    name: '.runar.py local bound inside an if arm, loop in the same arm',
    file: 'Lv.runar.py',
    text: py('if k > 0:\n    j = 7\n    for j in range(3):\n        assert_(j < 5)\n    assert_(j == k)\nassert_(k > 0)', 'k: Bigint'),
    v: 'j',
    at: '11:16',
  },
  {
    name: '.runar.py private helper parameter as the loop variable',
    file: 'Lv.runar.py',
    text: py(
      'assert_(self.h(k) == 2)',
      'k: Bigint',
      '\n    def h(self, n: Bigint) -> Bigint:\n        for n in range(3):\n            assert_(n < 5)\n        return n\n',
    ),
    v: 'n',
    at: '12:12',
  },
  {
    name: '.runar.rb private helper parameter as the loop variable',
    file: 'Lv.runar.rb',
    text: rb(
      'assert h(k) == 2',
      'k: Bigint',
      'k',
      '\n  params n: Bigint\n  def h(n)\n    for n in 0...3\n      assert n < 5\n    end\n    return n\n  end\n',
    ),
    v: 'n',
    at: '15:8',
  },
];

/** Known over-refusal (see the header): no read of the outer value after the inner loop. */
const NESTED: Trigger[] = [
  {
    name: '.runar.py nested loop reusing the outer name',
    file: 'Lv.runar.py',
    text: py('s = 0\nfor i in range(2):\n    for i in range(3):\n        s = s + i\nassert_(s == k)'),
    v: 'i',
    at: '11:16',
  },
  {
    name: '.runar.rb nested loop reusing the outer name',
    file: 'Lv.runar.rb',
    text: rb('s = 0\nfor i in 0...2\n  for i in 0...3\n    s = s + i\n  end\nend\nassert s == k'),
    v: 'i',
    at: '12:10',
  },
];

/**
 * Round 2 (review): a loop variable named like a contract PROPERTY. A bare
 * name that is not a local or a parameter reads the property on both
 * surfaces, so after `for z in ...` a bare `z` read the property, not the last
 * iterated value. Property `z` is constructor-initialised; the loop variable
 * sits on line 13, column 12 (py) / line 12, column 8 (rb).
 */
const PROP_PY = `from runar import SmartContract, Bigint, public, assert_

class Lv(SmartContract):
    z: Bigint

    def __init__(self, z: Bigint):
        super().__init__(z)
        self.z = z

    @public
    def m(self, k: Bigint):
        __LOOP__
`;
const PROP_RB = `require 'runar'

class Lv < Runar::SmartContract
  prop :z, Bigint

  def initialize(z)
    super(z)
    @z = z
  end

  runar_public k: Bigint
  def m(k)
    __LOOP__
  end
end
`;
const pyProp = (loop: string) => PROP_PY.replace('        __LOOP__', loop.split('\n').map((l) => `        ${l}`).join('\n'));
const rbProp = (loop: string) => PROP_RB.replace('    __LOOP__', loop.split('\n').map((l) => `    ${l}`).join('\n'));

const PROPERTY: Trigger[] = [
  {
    name: '.runar.py loop variable named like a property, bare read after (review round 2)',
    file: 'Lv.runar.py',
    text: pyProp('for z in range(3):\n    assert_(z < 5)\nassert_(z == k)'),
    v: 'z',
    at: '12:12',
  },
  {
    name: '.runar.rb loop variable named like a property, bare read after (review round 2)',
    file: 'Lv.runar.rb',
    text: rbProp('for z in 0...3 do\n  assert z < 5\nend\nassert z == k'),
    v: 'z',
    at: '13:8',
  },
];

/**
 * Every tier's fold-ON script for PROPERTY (both surfaces) before round 2
 * (HEAD 91278d116): the `00` before `7c9c` is the constructor slot of `z`.
 */
const PRE_FIX_PROPERTY_HEX = '00559f6951559f6952559f69007c9c';

/** Every tier's fold-ON script for TRIGGERS[0] and [1] before the fix (HEAD 9f4469fe7). */
const PRE_FIX_LOCAL_HEX = '5700559f6951559f6952559f697c9c';
/** Every tier's fold-ON script for TRIGGERS[2] and [3] before the fix (HEAD 9f4469fe7). */
const PRE_FIX_PARAM_HEX = '00559f6951559f6952559f69529c';

interface Control {
  name: string;
  file: string;
  text: string;
  /** Fold-ON hex before the change (HEAD 9f4469fe7, all seven tiers). */
  preFixHex: string;
  /** What the source computes: is k accepted? */
  ok: (k: bigint) => boolean;
}

const CONTROLS: Control[] = [
  // Round 2: the property read explicitly after a loop over another name
  // stays accepted (constructor slot `00`, so z = 0 in the executed script).
  {
    name: '.runar.py property read as self.z after a loop over i',
    file: 'Lv.runar.py',
    text: pyProp('for i in range(3):\n    assert_(i < 5)\nassert_(self.z == k)'),
    preFixHex: PRE_FIX_PROPERTY_HEX,
    ok: (k) => k === 0n,
  },
  {
    name: '.runar.rb property read as @z after a loop over i',
    file: 'Lv.runar.rb',
    text: rbProp('for i in 0...3 do\n  assert i < 5\nend\nassert @z == k'),
    preFixHex: PRE_FIX_PROPERTY_HEX,
    ok: (k) => k === 0n,
  },
  {
    name: '.runar.py two sequential loops reusing one name',
    file: 'Lv.runar.py',
    text: py('s = 0\nfor i in range(3):\n    s = s + i\nfor i in range(2):\n    s = s + i\nassert_(s == k)'),
    preFixHex: '538b7c9c',
    ok: (k) => k === 4n,
  },
  {
    name: '.runar.rb two sequential loops reusing one name',
    file: 'Lv.runar.rb',
    text: rb('s = 0\nfor i in 0...3\n  s = s + i\nend\nfor i in 0...2\n  s = s + i\nend\nassert s == k'),
    preFixHex: '538b7c9c',
    ok: (k) => k === 4n,
  },
  {
    name: '.runar.py fresh local after the loop',
    file: 'Lv.runar.py',
    text: py('s = 0\nfor i in range(3):\n    s = s + i\ni = 5\nassert_(s + i == k)'),
    preFixHex: '587c9c',
    ok: (k) => k === 8n,
  },
  {
    name: '.runar.rb fresh local after the loop',
    file: 'Lv.runar.rb',
    text: rb('s = 0\nfor i in 0...3\n  s = s + i\nend\ni = 5\nassert s + i == k'),
    preFixHex: '587c9c',
    ok: (k) => k === 8n,
  },
];

/** Refused before and after this change by the type checker. */
const STILL_REFUSED: { name: string; file: string; text: string }[] = [
  {
    name: '.runar.py loop variable read after the loop, no earlier binding',
    file: 'Lv.runar.py',
    text: py('for i in range(3):\n    assert_(i < 5)\nassert_(i == k)'),
  },
  {
    name: '.runar.rb loop variable read after the loop, no earlier binding',
    file: 'Lv.runar.rb',
    text: rb('for i in 0...3\n  assert i < 5\nend\nassert i == k'),
  },
];

function pushNum(n: bigint): string {
  if (n === 0n) return '00';
  if (n <= 16n) return (0x50 + Number(n)).toString(16);
  throw new Error('pushNum only handles 0..16');
}

function accepts(lockingHex: string, unlockingHex: string): boolean {
  try {
    return newConsensusSpend({
      ...CONSENSUS_SPEND_CONTEXT,
      lockingScript: LockingScript.fromHex(lockingHex),
      unlockingScript: UnlockingScript.fromHex(unlockingHex),
      otherInputs: [],
      outputs: [],
    }).validate();
  } catch {
    return false; // a thrown validation error is a failed spend
  }
}

let dir = '';
let seq = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0428-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});
function put(file: string, text: string): string {
  const d = mkdtempSync(join(dir, `c${seq++}-`));
  const p = join(d, file);
  writeFileSync(p, text);
  return p;
}

describe('F-0428: a py/rb for-loop variable that names an existing local or parameter is refused by every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  it('the scripts every tier emitted before the fix contradict the source (executed)', () => {
    // Local shape: CPython needs k = 2; the script took the pre-loop 7.
    expect(accepts(PRE_FIX_LOCAL_HEX, pushNum(7n))).toBe(true);
    expect(accepts(PRE_FIX_LOCAL_HEX, pushNum(2n))).toBe(false);
    // Parameter shape: CPython accepts every argument (i is 2 after the loop);
    // the script compared the caller's argument with 2.
    expect(accepts(PRE_FIX_PARAM_HEX, pushNum(2n))).toBe(true);
    for (const i of [0n, 1n, 3n, 7n]) expect(accepts(PRE_FIX_PARAM_HEX, pushNum(i))).toBe(false);
  });

  it('the property-shape script every tier emitted before round 2 contradicts the source (executed, z = 9)', () => {
    // Splice z = 9 (OP_9) into the property's constructor slot. CPython and
    // native Ruby leave z = 2 after the loop: they accept k = 2, reject k = 9.
    expect(PRE_FIX_PROPERTY_HEX.slice(-6)).toBe('007c9c');
    const spliced = PRE_FIX_PROPERTY_HEX.slice(0, -6) + '597c9c';
    expect(accepts(spliced, pushNum(9n))).toBe(true);
    expect(accepts(spliced, pushNum(2n))).toBe(false);
  });

  for (const c of [...TRIGGERS, ...NESTED, ...PROPERTY]) {
    it(`refused with the shared sentence: ${c.name}`, () => {
      const path = put(c.file, c.text);
      const want = DIAG(c.v);
      const located = `${basename(path)}:${c.at}: ${want}`;
      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const tier of TIERS) {
        const pinLoc = c.file.endsWith('.py') || !RB_UNLOCATED.has(tier.id);
        for (const off of [false, true]) {
          const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
          expected[key] = 'rejected';
          const t = off ? foldOff(tier) : tier;
          const r = judge(t, path);
          got[key] =
            r.verdict === 'rejected'
              ? r.diag.includes(pinLoc ? located : want)
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-300)}`
              : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  for (const c of STILL_REFUSED) {
    it(`still refused: ${c.name}`, () => {
      const path = put(c.file, c.text);
      const got: Record<string, string> = {};
      for (const tier of TIERS) {
        const r = judge(tier, path);
        got[tier.id] = r.verdict === 'rejected' ? 'rejected' : `ACCEPTED: ${compileHex(tier, path)}`;
      }
      expect(got).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'rejected'])));
    }, 900_000);
  }

  for (const c of CONTROLS) {
    it(`control compiles to one hex in all seven tiers and executes as the source: ${c.name}`, () => {
      const path = put(c.file, c.text);
      for (const off of [false, true]) {
        const got: Record<string, string> = {};
        let want = '';
        for (const tier of TIERS) {
          const t = off ? foldOff(tier) : tier;
          const hex = compileHex(t, path);
          if (want === '') want = hex;
          got[tier.id] = hex === want ? 'same' : `differs: ${hex}`;
        }
        expect(got, `fold ${off ? 'off' : 'on'}`).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'same'])));
        if (!off) expect(want).toBe(c.preFixHex);
        for (let k = 0n; k <= 9n; k++) {
          expect(accepts(want, pushNum(k)), `fold ${off ? 'off' : 'on'} k=${k}`).toBe(c.ok(k));
        }
      }
    }, 900_000);
  }
});
