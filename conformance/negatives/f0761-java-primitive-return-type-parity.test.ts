import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0761 (CX-BUG-155) — a private .runar.java method's primitive return type
// other than `boolean` / `void` is not a Rúnar type.
//
// Measured at HEAD 7528822c0 with `<T> helper(BigInteger x) { return x; }`
// called as `assertThat(helper(a) == 1)`: TS, Go, Rust, Zig and Ruby refuse
// every T in {int, long, byte, short, char, float, double} with
//   Type '<T>' of the return value of method 'helper' is not a Rúnar type
// The Java tier compiled every one of them to `519d00ac` (its primitive-return
// branch left the declared type unset), and the Python tier compiled `int`
// and `long` (it maps both to bigint).
//
// The rule: the TS reference's sentence above, now pinned for all seven
// tiers.
//
// What this proves, per tier, fold ON and fold OFF: the seven primitive
// return types are refused with that sentence; the control (the same helper
// declared `BigInteger`) compiles to one hex in all seven. What it does NOT
// prove: `int` / `long` as a PARAMETER, field or local type, which the
// Python tier still maps to bigint while the other six refuse (out of this
// item's scope); the other eight formats.
//
// The Zig rows run the stale local binary; Zig's source is unchanged here.

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0761-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, 'Probe.runar.java');
  writeFileSync(path, text);
  return path;
}

const java = (t: string) => `import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.PubKey;
import runar.lang.types.Sig;
import java.math.BigInteger;
import static runar.lang.Builtins.assertThat;
import static runar.lang.Builtins.checkSig;

class Probe extends SmartContract {
    @Readonly PubKey pk;
    Probe(PubKey pk) { super(pk); this.pk = pk; }
    ${t} helper(BigInteger x) { return x; }
    @Public
    void unlock(Sig sig, BigInteger a) { assertThat(helper(a) == 1); assertThat(checkSig(sig, pk)); }
}
`;

const PRIMS = ['int', 'long', 'byte', 'short', 'char', 'float', 'double'];

describe('F-0761: a private .runar.java helper with a non-Rúnar primitive return type is refused by every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const prim of PRIMS) {
    it(`refused: ${prim} helper(BigInteger x)`, () => {
      const path = write(java(prim));
      const msg = `Type '${prim}' of the return value of method 'helper' is not a Rúnar type`;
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
              ? r.diag.includes(msg)
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
              : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  it('control compiles to 519d00ac in all seven tiers: BigInteger helper(BigInteger x)', () => {
    const path = write(java('BigInteger'));
    for (const off of [false, true]) {
      const got: Record<string, string> = {};
      for (const tier of TIERS) {
        const t = off ? foldOff(tier) : tier;
        const hex = compileHex(t, path);
        got[tier.id] = hex === '519d00ac' ? 'same' : `differs: ${hex}`;
      }
      expect(got, `fold ${off ? 'off' : 'on'}`).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'same'])));
    }
  }, 900_000);
});
