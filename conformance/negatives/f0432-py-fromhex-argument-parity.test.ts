import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { LockingScript, UnlockingScript } from '@bsv/sdk';
import {
  CONSENSUS_SPEND_CONTEXT,
  newConsensusSpend,
} from '../../packages/runar-testing/src/consensus-spend.js';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

/**
 * F-0432 (CL-BUG-192) — `.runar.py` `bytes.fromhex(...)` takes exactly one
 * str literal; every other argument is refused by every tier with one located
 * sentence, `expected a string literal in bytes.fromhex()`.
 *
 * Before the fix (HEAD 9f4469fe7):
 *   - TS and Ruby took the argument token's TEXT as the hex: the audit probe
 *     PX1, `assert_(ab == bytes.fromhex(ab))` with a parameter `ab`, compiled
 *     to `01ab8800ac`: the constant 0xab, the parameter ignored;
 *   - Zig compiled an empty call `bytes.fromhex()` to an empty ByteString
 *     (`0087` for `assert_(ab == bytes.fromhex())`);
 *   - six tiers (all but Rust) took a BYTES literal `bytes.fromhex(b"ab")` as
 *     hex text and pushed 0x6162 (`02616287`); CPython raises TypeError
 *     ("fromhex() argument must be str, not bytes");
 *   - Go, Rust, Python and Java refused the non-literal forms, each with its
 *     own token-kind message.
 * The rule is now the same in all seven tiers: the argument must be a str
 * literal token, refused at the argument with the shared sentence (0-based
 * column, like every other `file:line:col` diagnostic). Odd-length and
 * non-hex str literals were and stay refused by the validator in all tiers.
 *
 * What this proves, per tier, fold ON and fold OFF: each row is refused with
 * the shared sentence at `12:36` (the argument, or the `)` of an empty call);
 * the Zig tier's pre-fix script for the empty call, executed on `@bsv/sdk`
 * Spend under consensus rules, accepts an empty `ab`; the controls (`"ab"`,
 * `'ab'`, `""`) compile to one hex in all seven tiers equal to the HEAD hex.
 * What it does NOT prove: other surfaces' hex-literal spellings (only the
 * `.runar.py` `bytes.fromhex` form is touched); spend behaviour of refused
 * shapes (they have no script).
 *
 * Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
 * rebuilt from this source (CI pins Zig 0.16.0).
 */

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

const DIAG = 'expected a string literal in bytes.fromhex()';

/** `arg` lands on line 12 at column 36 (0-based). */
const py = (arg: string) => `from runar import SmartContract, PubKey, Sig, ByteString, public, assert_, check_sig

class PX1(SmartContract):
    pk: PubKey

    def __init__(self, pk: PubKey):
        super().__init__(pk)
        self.pk = pk

    @public
    def unlock(self, sig: Sig, ab: ByteString):
        assert_(ab == bytes.fromhex(${arg}))
        assert_(check_sig(sig, self.pk))
`;

/** Zig's script for `bytes.fromhex()` in a method that only checks `ab` (HEAD 9f4469fe7). */
const ZIG_EMPTY_CALL_HEX = '0087';

const BAD: { name: string; arg: string }[] = [
  { name: 'audit probe PX1: the parameter ab (verbatim)', arg: 'ab' },
  { name: 'empty call', arg: '' },
  { name: 'bytes literal b"ab"', arg: 'b"ab"' },
  { name: "bytes literal b'ab'", arg: "b'ab'" },
  { name: 'number 5', arg: '5' },
  { name: 'True', arg: 'True' },
  { name: 'an identifier that reads as hex: dead', arg: 'dead' },
];

const CONTROLS: { name: string; arg: string; hex: string }[] = [
  { name: 'double-quoted "ab"', arg: '"ab"', hex: '01ab8800ac' },
  { name: "single-quoted 'ab'", arg: "'ab'", hex: '01ab8800ac' },
  { name: 'empty string ""', arg: '""', hex: '008800ac' },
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
  dir = mkdtempSync(join(tmpdir(), 'f0432-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});
function write(text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, 'PX1.runar.py');
  writeFileSync(path, text);
  return path;
}

describe('F-0432: a .runar.py bytes.fromhex() argument that is not a str literal is refused by every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  it("Zig's pre-fix script for an empty call accepts an empty argument (executed)", () => {
    expect(accepts(ZIG_EMPTY_CALL_HEX, '00')).toBe(true);
  });

  for (const c of BAD) {
    it(`refused at the argument: ${c.name}`, () => {
      const path = write(py(c.arg));
      const want = `PX1.runar.py:12:36: ${DIAG}`;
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
              ? r.diag.includes(want)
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
      const path = write(py(c.arg));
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
