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
 * F-0429 (CL-BUG-167) — a `.runar.rb` `runar_public` / `params` line that is
 * not followed by the `def` it describes is refused by every tier, with one
 * shared sentence, at the directive.
 *
 * All seven Ruby-surface parsers kept `runar_public` pending until the next
 * `def`, across a `prop`, a bare `private` / `public` marker, or to the end of
 * the class. The audit probe CVisLeak
 *
 *   runar_public
 *   prop :z, Bigint
 *   def helper
 *     assert true
 *   end
 *
 * therefore published `helper` in all seven tiers: `76009c63755167519d009c68`,
 * whose method 0 is OP_TRUE, so anyone spends it with the selector alone. The
 * native Ruby DSL attaches that `runar_public` to `prop :z`'s `attr_reader`
 * (its `method_added` hook fires for the reader), and `P.runar_methods` has no
 * `helper`: native tests saw no such spending path. Byte parity could not
 * see it, all tiers agreed.
 *
 * What this proves, per tier, fold ON and fold OFF:
 *   - the verbatim probe and the other shapes that reached the leak (a bare
 *     `private` or `public` marker in between, `params` then `prop`, a typed
 *     `runar_public a: Bigint` then `prop`) and a `runar_public` / `params`
 *     with nothing after it before the class `end` are refused with the
 *     shared sentence naming the directive, located at the directive
 *     (`line:column`, 1-based line, 0-based column) in ts, go, zig, ruby and
 *     java; the Rust and Python tiers' Ruby parsers report class-body
 *     refusals without a location, so only the sentence is pinned there;
 *   - the pinned pre-fix script, executed on `@bsv/sdk` Spend under consensus
 *     rules, accepts the bare selector `OP_0` (the leaked OP_TRUE arm);
 *   - controls compile to one hex in all seven tiers, equal to the HEAD hex:
 *     `runar_public` directly above an explicit public helper, a bare
 *     `private` after a completed `def` followed by `params` + `def`, and
 *     `runar_sighash` between `runar_public` and its `def`.
 * What it does NOT prove:
 *   - `runar_public` directly above `def initialize`: the compilers drop it
 *     there (the constructor is not a spending entry point) while the native
 *     DSL carries it to the NEXT def. Not changed here; the compiled script
 *     has fewer spending paths than native, not more;
 *   - a bare `private` marker that native Ruby honours: Rúnar visibility comes
 *     from `runar_public` only, as before; the marker just may no longer
 *     separate a pending directive from its `def`;
 *   - spend behaviour of refused shapes (they have no script).
 *
 * Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
 * rebuilt from this source (CI pins Zig 0.16.0).
 */

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

const DIAG = (d: string) =>
  `'${d}' must be followed directly by the 'def' of the method it describes `
  + "(only 'runar_public', 'params' or 'runar_sighash' may come between); "
  + "a 'prop', a 'private' or 'public' marker, or the end of the class in between leaves it attached to no method. "
  + 'Move it to the line above the method it describes.';

/** Tiers whose `.runar.rb` class-body refusals carry no location. */
const UNLOCATED = new Set(['rust', 'python']);

/** `extra` is inserted after `prop :k` (line 5 onwards); `tail` before the class `end`. */
function rb(extra: string, tail = ''): string {
  return `require 'runar'

class P < Runar::SmartContract
  prop :k, Bigint
${extra}
  runar_public a: Bigint
  def unlock(a)
    assert a == @k
  end
${tail}end
`;
}

/** Verbatim audit probe CVisLeak.runar.rb. */
const PROBE = `require 'runar'

class P < Runar::SmartContract
  prop :k, Bigint

  runar_public
  prop :z, Bigint
  def helper
    assert true
  end

  runar_public a: Bigint
  def unlock(a)
    assert a == @k
  end
end
`;

/** Every tier's bytes for PROBE before the fix (HEAD 9f4469fe7): method 0 is OP_TRUE. */
const PRE_FIX_PROBE_HEX = '76009c63755167519d009c68';

const HELPER = '  def helper\n    assert true\n  end\n';

interface Bad {
  name: string;
  text: string;
  directive: string;
  /** `line:column` of the directive. */
  at: string;
}

const BAD: Bad[] = [
  { name: 'audit probe CVisLeak (runar_public, prop, def helper)', text: PROBE, directive: 'runar_public', at: '6:2' },
  {
    name: 'runar_public, bare private, def helper',
    text: rb('', `\n  runar_public\n  private\n${HELPER}`),
    directive: 'runar_public',
    at: '11:2',
  },
  {
    name: 'runar_public, bare public, def helper',
    text: rb('', `\n  runar_public\n  public\n${HELPER}`),
    directive: 'runar_public',
    at: '11:2',
  },
  {
    name: 'typed runar_public a: Bigint, prop, def',
    text: rb('\n  runar_public b: Bigint\n  prop :z, Bigint\n  def helper(b)\n    assert b == 1\n  end'),
    directive: 'runar_public',
    at: '6:2',
  },
  {
    name: 'params, prop, def',
    text: rb('\n  params b: Bigint\n  prop :z, Bigint\n  def helper(b)\n    b == 1\n  end'),
    directive: 'params',
    at: '6:2',
  },
  { name: 'runar_public dangling before the class end', text: rb('', '\n  runar_public\n'), directive: 'runar_public', at: '11:2' },
  { name: 'params dangling before the class end', text: rb('', '\n  params b: Bigint\n'), directive: 'params', at: '11:2' },
];

interface Control {
  name: string;
  text: string;
  hex: string;
}

const CONTROLS: Control[] = [
  {
    name: 'runar_public directly above an explicit public helper',
    text: PROBE.replace('  runar_public\n  prop :z, Bigint\n', '  prop :z, Bigint\n\n  runar_public\n'),
    hex: PRE_FIX_PROBE_HEX,
  },
  {
    name: 'bare private after a completed def, then params + def',
    text: rb('', '\n  private\n\n  params x: Bigint\n  def check(x)\n    x == @k\n  end\n'),
    hex: '009c',
  },
  {
    name: 'runar_sighash between runar_public and its def',
    text: `require 'runar'

class P < Runar::SmartContract
  prop :k, PubKey

  runar_public sig: Sig
  runar_sighash 'ALL|FORKID'
  def unlock(sig)
    assert check_sig(sig, @k)
  end
end
`,
    hex: '00ac',
  },
];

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
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0429-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});
function write(text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, 'P.runar.rb');
  writeFileSync(path, text);
  return path;
}

describe('F-0429: a .runar.rb runar_public / params not followed by its def is refused by every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  it('the pre-fix script of the probe spends with the bare selector (executed)', () => {
    // Unlocking script `OP_0`: selector 0, no arguments -> the leaked `helper`.
    expect(accepts(PRE_FIX_PROBE_HEX, '00')).toBe(true);
  });

  for (const c of BAD) {
    it(`refused at the directive: ${c.name}`, () => {
      const path = write(c.text);
      const want = DIAG(c.directive);
      const located = `${basename(path)}:${c.at}: ${want}`;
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
              ? r.diag.includes(UNLOCATED.has(tier.id) ? want : located)
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-300)}`
              : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  for (const c of CONTROLS) {
    it(`control compiles to one hex in all seven tiers: ${c.name}`, () => {
      const path = write(c.text);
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
        expect(want, `fold ${off ? 'off' : 'on'}`).toBe(c.hex);
      }
    }, 900_000);
  }
});
