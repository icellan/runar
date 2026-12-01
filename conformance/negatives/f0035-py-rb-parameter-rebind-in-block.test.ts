import { describe, it, expect, beforeAll } from 'vitest';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { LockingScript, UnlockingScript } from '@bsv/sdk';
import {
  CONSENSUS_SPEND_CONTEXT,
  newConsensusSpend,
} from '../../packages/runar-testing/src/consensus-spend.js';
import { buildSourceTiers, judge } from './tier-harness.js';

/**
 * F-0035 — on `.runar.py` and `.runar.rb`, a plain assignment to a method
 * parameter inside an `if` arm or a loop body is refused by every tier.
 *
 * Python and Ruby have no declaration keyword, so the fourteen surface parsers
 * decide "declaration or assignment" by whether the name is already a local
 * of the method. Parameters were not in that set. `b = b + 1` under an `if`
 * therefore DECLARED a block-local `b`, and every read after the block saw
 * the caller's argument. For
 *
 *   def m(self, b: Bigint, c: bool):
 *       if c:
 *           b = b + 1
 *       assert_(b == 6)
 *
 * all seven tiers emitted one script that accepts (b=6, c=true) and rejects
 * (b=5, c=true): the opposite of the source. Byte parity could not see it.
 *
 * The same statement at the top level of a method was already refused by
 * every tier ("'b' is already declared in this scope and cannot be
 * re-declared"). This change extends that refusal into arms and loop bodies,
 * with its own sentence. It emits no opcodes and moves no bytes.
 *
 * What this proves, per tier, for every trigger shape below: the tier either
 * refuses with the shared sentence, or emits bytes that execute exactly as the
 * source on `@bsv/sdk` Spend under consensus rules for b in 0..9 and both
 * values of c. The script all seven tiers emitted before the fix is pinned and
 * executed, so the test shows the old bytes were wrong and that a tier which
 * still emits them fails.
 * Controls stay accepted with one hex across the tiers, equal to the hex
 * measured before the change, and execute as the source: a local rebound in an
 * arm, a fresh arm-local, the compound `b += 1` in an arm (already an
 * assignment), and a method whose arm-local is named like ANOTHER method's
 * parameter (the parameter set is per method).
 *
 * KNOWN OVER-REFUSAL, recorded on purpose: a parameter rebound in an arm and
 * never read after the block (`OVER_REFUSED` below). Its pre-fix script is
 * pinned and executes as the source, so refusing it loses a correct program.
 * The rule cannot tell it apart without a liveness analysis in fourteen
 * parsers.
 *
 * What it does NOT prove:
 *   - that these programs compile correctly: they are refused. The reviewer's
 *     remediation (treat the statement as an assignment) is NOT implemented,
 *     so the "accepts (b=k-1, c=true)" half of CL-BUG-166's assertion is unmet;
 *   - the top-level rebind, which keeps its older, different diagnostic (only
 *     "still refused" is asserted here);
 *   - a bare name that is a contract PROPERTY (`count = count + x`): that is
 *     the F-0030 residual, a sibling defect, still open;
 *   - stateful contracts or `--ir` inputs;
 *   - any spelling not listed: Ruby modifier-if, `times`/`each` blocks and
 *     Python tuple assignment are not accepted by any tier's parser today
 *     (measured), so they cannot reach this rule.
 */

const K = 6n;

function py(body: string, extra = ''): string {
  const lines = body.split('\n').map((l) => `        ${l}`).join('\n');
  return `from runar import SmartContract, Bigint, public, assert_

class Rb(SmartContract):
    def __init__(self):
        super().__init__()

    @public
    def m(self, b: Bigint, c: bool):
${lines}
${extra}`;
}

function rb(body: string, extra = ''): string {
  const lines = body.split('\n').map((l) => `    ${l}`).join('\n');
  return `require 'runar'

class Rb < Runar::SmartContract
  def initialize
    super()
  end

  runar_public b: Bigint, c: Boolean
  def m(b, c)
${lines}
  end
${extra}end
`;
}

interface Shape {
  name: string;
  file: string;
  text: string;
  /** What the source computes: does (b, c) satisfy the method? */
  ok: (b: bigint, c: boolean) => boolean;
}

const eqK = (f: (b: bigint, c: boolean) => bigint) => (b: bigint, c: boolean) => f(b, c) === K;

const TRIGGERS: Shape[] = [
  {
    name: '.runar.py if arm (audit probe DYN-22 shape)',
    file: 'Rb.runar.py',
    text: py('if c:\n    b = b + 1\nassert_(b == 6)'),
    ok: eqK((b, c) => (c ? b + 1n : b)),
  },
  {
    name: '.runar.rb if arm',
    file: 'Rb.runar.rb',
    text: rb('if c\n  b = b + 1\nend\nassert b == 6'),
    ok: eqK((b, c) => (c ? b + 1n : b)),
  },
  {
    name: '.runar.py typed rebind in an if arm',
    file: 'Rb.runar.py',
    text: py('if c:\n    b: Bigint = b + 1\nassert_(b == 6)'),
    ok: eqK((b, c) => (c ? b + 1n : b)),
  },
  {
    name: '.runar.py if/else, both arms',
    file: 'Rb.runar.py',
    text: py('if c:\n    b = b + 1\nelse:\n    b = b + 2\nassert_(b == 6)'),
    ok: eqK((b, c) => (c ? b + 1n : b + 2n)),
  },
  {
    name: '.runar.rb if/else, both arms',
    file: 'Rb.runar.rb',
    text: rb('if c\n  b = b + 1\nelse\n  b = b + 2\nend\nassert b == 6'),
    ok: eqK((b, c) => (c ? b + 1n : b + 2n)),
  },
  {
    name: '.runar.py else arm only',
    file: 'Rb.runar.py',
    text: py('if c:\n    assert_(b > 0)\nelse:\n    b = b + 2\nassert_(b == 6)'),
    ok: (b, c) => (c ? b > 0n && b === K : b + 2n === K),
  },
  {
    name: '.runar.rb else arm only',
    file: 'Rb.runar.rb',
    text: rb('if c\n  assert b > 0\nelse\n  b = b + 2\nend\nassert b == 6'),
    ok: (b, c) => (c ? b > 0n && b === K : b + 2n === K),
  },
  {
    name: '.runar.py elif arm',
    file: 'Rb.runar.py',
    text: py('if c:\n    assert_(b > 0)\nelif b > 4:\n    b = b + 1\nassert_(b == 6)'),
    ok: (b, c) => (c ? b > 0n && b === K : (b > 4n ? b + 1n : b) === K),
  },
  {
    name: '.runar.rb elsif arm',
    file: 'Rb.runar.rb',
    text: rb('if c\n  assert b > 0\nelsif b > 4\n  b = b + 1\nend\nassert b == 6'),
    ok: (b, c) => (c ? b > 0n && b === K : (b > 4n ? b + 1n : b) === K),
  },
  {
    name: '.runar.rb unless arm',
    file: 'Rb.runar.rb',
    text: rb('unless c\n  b = b + 1\nend\nassert b == 6'),
    ok: eqK((b, c) => (c ? b : b + 1n)),
  },
  {
    name: '.runar.py loop body',
    file: 'Rb.runar.py',
    text: py('for i in range(3):\n    b = b + i\nassert_(b == 6)'),
    ok: eqK((b) => b + 3n),
  },
  {
    name: '.runar.rb loop body',
    file: 'Rb.runar.rb',
    text: rb('for i in 0...3\n  b = b + i\nend\nassert b == 6'),
    ok: eqK((b) => b + 3n),
  },
  {
    name: '.runar.py nested if',
    file: 'Rb.runar.py',
    text: py('if c:\n    if b > 3:\n        b = b + 1\nassert_(b == 6)'),
    ok: eqK((b, c) => (c && b > 3n ? b + 1n : b)),
  },
  {
    name: '.runar.rb nested if',
    file: 'Rb.runar.rb',
    text: rb('if c\n  if b > 3\n    b = b + 1\n  end\nend\nassert b == 6'),
    ok: eqK((b, c) => (c && b > 3n ? b + 1n : b)),
  },
  {
    name: '.runar.py if inside a loop body',
    file: 'Rb.runar.py',
    text: py('for i in range(2):\n    if c:\n        b = b + i\nassert_(b == 6)'),
    ok: eqK((b, c) => (c ? b + 1n : b)),
  },
  {
    name: '.runar.rb if inside a loop body',
    file: 'Rb.runar.rb',
    text: rb('for i in 0...2\n  if c\n    b = b + i\n  end\nend\nassert b == 6'),
    ok: eqK((b, c) => (c ? b + 1n : b)),
  },
  {
    name: '.runar.py boolean parameter',
    file: 'Rb.runar.py',
    text: py('if b > 0:\n    c = not c\nassert_(c)\nassert_(b == 6)'),
    ok: (b, c) => (b > 0n ? !c : c) && b === K,
  },
  {
    name: '.runar.rb boolean parameter',
    file: 'Rb.runar.rb',
    text: rb('if b > 0\n  c = !c\nend\nassert c\nassert b == 6'),
    ok: (b, c) => (b > 0n ? !c : c) && b === K,
  },
  {
    name: '.runar.py private helper parameter',
    file: 'Rb.runar.py',
    text: py(
      'assert_(self.bump(b, c) == 6)',
      '\n    def bump(self, v: Bigint, c: bool) -> Bigint:\n        if c:\n            v = v + 1\n        return v\n',
    ),
    ok: eqK((b, c) => (c ? b + 1n : b)),
  },
  {
    name: '.runar.rb private helper parameter',
    file: 'Rb.runar.rb',
    text: rb(
      'assert bump(b, c) == 6',
      '\n  params v: Bigint, c: Boolean\n  def bump(v, c)\n    if c\n      v = v + 1\n    end\n    return v\n  end\n',
    ),
    ok: eqK((b, c) => (c ? b + 1n : b)),
  },
];

/** A snake_case parameter: the AST name is camelCase, the source name is not. */
const SNAKE: Shape[] = [
  {
    name: '.runar.py snake_case parameter',
    file: 'Rb.runar.py',
    text: py('if c:\n    b = b + 1\nassert_(b == 6)').replace(/\bb\b/g, 'my_val'),
    ok: eqK((b, c) => (c ? b + 1n : b)),
  },
  {
    name: '.runar.rb snake_case parameter',
    file: 'Rb.runar.rb',
    text: rb('if c\n  b = b + 1\nend\nassert b == 6').replace(/\bb\b/g, 'my_val'),
    ok: eqK((b, c) => (c ? b + 1n : b)),
  },
];

/**
 * The script all seven tiers emitted for the first two TRIGGERS before the
 * fix (measured at 3b3c9152e; the `.runar.py` and `.runar.rb` spellings
 * compiled to the same bytes).
 */
const PRE_FIX_IF_ARM_HEX = '767600877c51879b6963768b6700687c569c77';

/**
 * Known over-refusal: the rebound parameter is never read after the block, so
 * the block-local reading was harmless. Pre-fix hex measured at 3b3c9152e,
 * identical on both surfaces and in all seven tiers.
 */
const OVER_REFUSED: (Shape & { preFixHex: string })[] = [
  {
    name: '.runar.py rebound in an arm, never read after the block',
    file: 'Rb.runar.py',
    text: py('if c:\n    b = b + 1\n    assert_(b == 6)\nelse:\n    assert_(b == 6)'),
    ok: eqK((b, c) => (c ? b + 1n : b)),
    preFixHex: '767600877c51879b69638b569c67569c68',
  },
  {
    name: '.runar.rb rebound in an arm, never read after the block',
    file: 'Rb.runar.rb',
    text: rb('if c\n  b = b + 1\n  assert b == 6\nelse\n  assert b == 6\nend'),
    ok: eqK((b, c) => (c ? b + 1n : b)),
    preFixHex: '767600877c51879b69638b569c67569c68',
  },
];

/** Controls: accepted before and after, one hex, equal to the pre-fix hex. */
const CONTROLS: (Shape & { preFixHex: string })[] = [
  {
    name: '.runar.py local copied before the block, rebound in the arm',
    file: 'Rb.runar.py',
    text: py('x = b\nif c:\n    x = x + 1\nassert_(x == 6)'),
    ok: eqK((b, c) => (c ? b + 1n : b)),
    preFixHex: '767600877c51879b696351787c9367766877569c',
  },
  {
    name: '.runar.rb local copied before the block, rebound in the arm',
    file: 'Rb.runar.rb',
    text: rb('x = b\nif c\n  x = x + 1\nend\nassert x == 6'),
    ok: eqK((b, c) => (c ? b + 1n : b)),
    preFixHex: '767600877c51879b696351787c9367766877569c',
  },
  {
    name: '.runar.py compound assignment to the parameter in an arm',
    file: 'Rb.runar.py',
    text: py('if c:\n    b += 1\nassert_(b == 6)'),
    ok: eqK((b, c) => (c ? b + 1n : b)),
    preFixHex: '767600877c51879b6963768b67766877569c',
  },
  {
    name: '.runar.rb compound assignment to the parameter in an arm',
    file: 'Rb.runar.rb',
    text: rb('if c\n  b += 1\nend\nassert b == 6'),
    ok: eqK((b, c) => (c ? b + 1n : b)),
    preFixHex: '767600877c51879b6963768b67766877569c',
  },
  {
    name: '.runar.py fresh arm-local',
    file: 'Rb.runar.py',
    text: py('if c:\n    y = b + 1\n    assert_(y > 0)\nassert_(b == 6)'),
    ok: (b, c) => (!c || b + 1n > 0n) && b === K,
    preFixHex: '767600877c51879b6963768b00a06968569c',
  },
  {
    name: '.runar.rb fresh arm-local',
    file: 'Rb.runar.rb',
    text: rb('if c\n  y = b + 1\n  assert y > 0\nend\nassert b == 6'),
    ok: (b, c) => (!c || b + 1n > 0n) && b === K,
    preFixHex: '767600877c51879b6963768b00a06968569c',
  },
];

/**
 * Per-method reset: `y` is a parameter of `n` and a fresh arm-local of `m`.
 * Two public methods, so the unlocking script carries a selector; only parity
 * and the pre-fix bytes are asserted for these.
 */
const OTHER_METHOD_PARAM: { name: string; file: string; text: string }[] = [
  {
    name: ".runar.py arm-local named like another method's parameter",
    file: 'Rb.runar.py',
    text: py(
      'if c:\n    y = b + 1\n    assert_(y > 0)\nassert_(b == 6)',
      '\n    @public\n    def n(self, y: Bigint, c: bool):\n        assert_(y == 6)\n',
    ),
  },
  {
    name: ".runar.rb arm-local named like another method's parameter",
    file: 'Rb.runar.rb',
    text: rb(
      'if c\n  y = b + 1\n  assert y > 0\nend\nassert b == 6',
      '\n  runar_public y: Bigint, c: Boolean\n  def n(y, c)\n    assert y == 6\n  end\n',
    ),
  },
];

/**
 * Constructor parameters. Before this change an `if` in a py/rb constructor
 * body that rebinds a parameter compiled (the statement had no effect on the
 * script); the rule now refuses it in every tier. Recorded here because it is
 * a verdict change. Several tiers parse the constructor on a separate path.
 */
const CONSTRUCTOR: { name: string; file: string; text: string }[] = [
  {
    name: '.runar.py constructor parameter rebound in an if arm',
    file: 'Rb.runar.py',
    text: `from runar import SmartContract, Bigint, public, assert_

class Rb(SmartContract):
    k: Bigint

    def __init__(self, k: Bigint):
        super().__init__(k)
        if k > 0:
            k = k + 1
        self.k = k

    @public
    def m(self, b: Bigint, c: bool):
        assert_(b == self.k)
`,
  },
  {
    name: '.runar.rb constructor parameter rebound in an if arm',
    file: 'Rb.runar.rb',
    text: `require 'runar'

class Rb < Runar::SmartContract
  prop :k, Bigint

  def initialize(k)
    super(k)
    if k > 0
      k = k + 1
    end
    @k = k
  end

  runar_public b: Bigint, c: Boolean
  def m(b, c)
    assert b == @k
  end
end
`,
  },
];

/** Already refused before this change, by an older rule; must stay refused. */
const TOP_LEVEL: { name: string; file: string; text: string }[] = [
  { name: '.runar.py top-level rebind', file: 'Rb.runar.py', text: py('b = b + 1\nassert_(b == 6)') },
  { name: '.runar.rb top-level rebind', file: 'Rb.runar.rb', text: rb('b = b + 1\nassert b == 6') },
];

const DIAG =
  /'([A-Za-z_]\w*)' is a method parameter, and this format has no declaration keyword: assigning to it inside an if branch or loop body would declare a new block-local variable and leave the parameter unchanged after the block\. Copy the parameter into a local variable before the block and assign to that instead\./;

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

/** The (b, c) pairs on which the script and the source disagree. */
function disagreements(hex: string, ok: Shape['ok']): string[] {
  const out: string[] = [];
  for (let b = 0n; b <= 9n; b++) {
    for (const c of [false, true]) {
      const got = accepts(hex, pushNum(b) + (c ? '51' : '00'));
      if (got !== ok(b, c)) out.push(`(b=${b},c=${c}) script ${got ? 'accepts' : 'rejects'}`);
    }
  }
  return out;
}

const TIERS = buildSourceTiers();

let dir = '';
let seq = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0035-param-rebind-'));
});
function put(file: string, text: string): string {
  const d = mkdtempSync(join(dir, `c${seq++}-`));
  const p = join(d, file);
  writeFileSync(p, text);
  return p;
}

const lastLine = (s: string) => s.trim().split('\n').pop()!.trim();

describe('F-0035: py/rb plain assignment to a parameter inside an arm or loop body — seven tiers, executed on @bsv/sdk', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  it('the script every tier emitted before the fix contradicts the source', () => {
    // Source: c=true needs b+1 == 6. The old bytes accept b=6 and reject b=5.
    expect(accepts(PRE_FIX_IF_ARM_HEX, pushNum(6n) + '51')).toBe(true);
    expect(accepts(PRE_FIX_IF_ARM_HEX, pushNum(5n) + '51')).toBe(false);
    expect(disagreements(PRE_FIX_IF_ARM_HEX, TRIGGERS[0]!.ok).length).toBeGreaterThan(0);
  });

  for (const s of [...TRIGGERS, ...SNAKE]) {
    it(`refused, or executes as the source: ${s.name}`, () => {
      const path = put(s.file, s.text);
      const got: Record<string, string> = {};
      for (const tier of TIERS) {
        const r = judge(tier, path);
        if (r.verdict === 'rejected') {
          got[tier.id] = DIAG.test(r.diag.replace(/\s+/g, ' '))
            ? 'refused'
            : `refused with the wrong diagnostic: ${r.diag.slice(-300)}`;
        } else {
          const bad = disagreements(lastLine(r.diag), s.ok);
          got[tier.id] = bad.length === 0 ? 'executes as the source' : `MISCOMPILED: ${bad.slice(0, 4).join('; ')}`;
        }
      }
      const verdicts = new Set(Object.values(got));
      expect(
        verdicts.size === 1 && (verdicts.has('refused') || verdicts.has('executes as the source')),
        JSON.stringify(got, null, 1),
      ).toBe(true);
    }, 900_000);
  }

  for (const s of SNAKE) {
    it(`the diagnostic names the parameter as the source spells it: ${s.name}`, () => {
      const path = put(s.file, s.text);
      for (const tier of TIERS) {
        const r = judge(tier, path);
        expect(r.verdict, tier.id).toBe('rejected');
        expect(DIAG.exec(r.diag.replace(/\s+/g, ' '))?.[1], tier.id).toBe('my_val');
      }
    }, 900_000);
  }

  for (const s of OVER_REFUSED) {
    it(`known over-refusal (pre-fix bytes were correct): ${s.name}`, () => {
      expect(disagreements(s.preFixHex, s.ok)).toEqual([]);
      const path = put(s.file, s.text);
      const got: Record<string, string> = {};
      for (const tier of TIERS) {
        const r = judge(tier, path);
        got[tier.id] = r.verdict === 'rejected' && DIAG.test(r.diag.replace(/\s+/g, ' ')) ? 'refused' : r.verdict;
      }
      expect(got).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'refused'])));
    }, 900_000);
  }

  for (const s of CONTROLS) {
    it(`control keeps its pre-fix bytes and executes as the source: ${s.name}`, () => {
      const path = put(s.file, s.text);
      const got: Record<string, string> = {};
      for (const tier of TIERS) {
        const r = judge(tier, path);
        got[tier.id] = r.verdict === 'accepted' ? lastLine(r.diag) : `REFUSED: ${r.diag.slice(-200)}`;
      }
      expect(got).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, s.preFixHex])));
      expect(disagreements(s.preFixHex, s.ok)).toEqual([]);
    }, 900_000);
  }

  for (const s of OTHER_METHOD_PARAM) {
    it(`control accepted with one hex: ${s.name}`, () => {
      const path = put(s.file, s.text);
      const hexes = new Set<string>();
      for (const tier of TIERS) {
        const r = judge(tier, path);
        expect(r.verdict, `${tier.id}: ${r.diag.slice(-200)}`).toBe('accepted');
        hexes.add(lastLine(r.diag));
      }
      expect(hexes.size).toBe(1);
    }, 900_000);
  }

  it('the two surfaces agree on the per-method-reset control', () => {
    const hexes = OTHER_METHOD_PARAM.map((s) => {
      const r = judge(TIERS.find((t) => t.id === 'ts')!, put(s.file, s.text));
      expect(r.verdict).toBe('accepted');
      return lastLine(r.diag);
    });
    expect(hexes[0]).toBe(hexes[1]);
    expect(hexes[0]).toBe(OTHER_METHOD_PARAM_PRE_FIX_HEX);
  }, 900_000);

  for (const s of CONSTRUCTOR) {
    it(`refused: ${s.name}`, () => {
      const path = put(s.file, s.text);
      const got: Record<string, string> = {};
      for (const tier of TIERS) {
        const r = judge(tier, path);
        got[tier.id] = r.verdict === 'rejected' && DIAG.test(r.diag.replace(/\s+/g, ' ')) ? 'refused' : r.verdict;
      }
      expect(got).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'refused'])));
    }, 900_000);
  }

  for (const s of TOP_LEVEL) {
    it(`still refused by the older rule: ${s.name}`, () => {
      const path = put(s.file, s.text);
      const got: Record<string, string> = {};
      for (const tier of TIERS) {
        const r = judge(tier, path);
        got[tier.id] = r.verdict === 'rejected' && !DIAG.test(r.diag.replace(/\s+/g, ' ')) ? 'refused (older rule)' : r.verdict;
      }
      expect(got).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'refused (older rule)'])));
    }, 900_000);
  }
});

/** Measured at 3b3c9152e: both surfaces, all seven tiers. */
const OTHER_METHOD_PARAM_PRE_FIX_HEX =
  '76009c6375767600877c51879b6963768b00a06968569c67519d767600877c51879b697c569c7768';
