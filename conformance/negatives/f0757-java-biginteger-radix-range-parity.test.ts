import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0757 (CX-BUG-147) — the radix of a .runar.java `new BigInteger(str,
// radix)` is an integer literal from 2 to 36 (java.math.BigInteger's
// Character.MIN_RADIX..MAX_RADIX), and the argument list is complete.
//
// Measured at HEAD 7528822c0 with `assertThat(r == new BigInteger(<args>))`:
//   ("12", 1), ("12", 4294967312L), ("12", 99999999999L): the Go tier
//      PANICKED (big.Int.SetString: invalid number base), TS folded the
//      out-of-int values with a made-up digit alphabet, the Java tier narrowed
//      4294967312L to 16 and folded 18 (F-0764), stale Zig folded 12;
//   ("12", 0): Go, Python and Ruby folded 12 (their libraries read base 0 as
//      "detect the prefix"); java.math.BigInteger throws;
//   ("12", 37): TS and Go folded 39; the others refused;
//   ("12", ) (a bare comma): every hand-written tier folded 12 with the
//      decimal default; javac refuses the syntax.
// The Rust tier refused all but the bare comma.
//
// The rule. Every tier reads the radix like any Java integer literal (so
// `16L` and `0x10` are 16), refuses anything outside 2..36, a missing or
// non-literal radix after the comma, and requires the closing `)`. The
// refusal is `cannot parse ... new BigInteger(...` in every tier (the Java
// tier quotes with backticks; for the bare comma it is javac's syntax error,
// so the Java row is verdict-only there).
//
// What this proves, per tier, fold ON and fold OFF: the six shapes above are
// refused (none panics); the controls ("12", 16L) and ("12", 0x10), both 18,
// and ("z", 36), 35, compile to the pinned hex in all seven. What it does NOT
// prove: a missing `)` on its own (the enclosing call's `)` stands in for it,
// and the enclosing call then fails to close in every tier); the other eight
// formats.
//
// Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
// rebuilt from this source (CI pins Zig 0.16.0).

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0757-'));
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

const java = (args: string) => `import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import java.math.BigInteger;
import static runar.lang.Builtins.assertThat;

class Probe extends SmartContract {
    @Public
    void unlock(BigInteger r) { assertThat(r == new BigInteger(${args})); }
}
`;

const BAD: { args: string; javaVerdictOnly?: boolean }[] = [
  { args: '"12", 0' },
  { args: '"12", 1' },
  { args: '"12", 37' },
  { args: '"12", 4294967312L' },
  { args: '"12", 99999999999L' },
  { args: '"12", ', javaVerdictOnly: true },
];

describe('F-0757: new BigInteger(str, radix) takes a radix literal from 2 to 36 in every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of BAD) {
    it(`refused: new BigInteger(${c.args})`, () => {
      const path = write(java(c.args));
      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const tier of TIERS) {
        for (const off of [false, true]) {
          const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
          expected[key] = 'rejected';
          const t = off ? foldOff(tier) : tier;
          const r = judge(t, path);
          const pinned = !(c.javaVerdictOnly && tier.id === 'java');
          got[key] =
            r.verdict === 'rejected'
              ? !pinned || (r.diag.includes('cannot parse') && r.diag.includes('new BigInteger('))
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
              : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  const CONTROLS = [
    { args: '"12", 16L', hex: '01129c' },
    { args: '"12", 0x10', hex: '01129c' },
    { args: '"z", 36', hex: '01239c' },
  ];
  for (const c of CONTROLS) {
    it(`control compiles to ${c.hex} in all seven tiers: new BigInteger(${c.args})`, () => {
      const path = write(java(c.args));
      for (const off of [false, true]) {
        const got: Record<string, string> = {};
        for (const tier of TIERS) {
          const t = off ? foldOff(tier) : tier;
          const hex = compileHex(t, path);
          got[tier.id] = hex === c.hex ? 'same' : `differs: ${hex}`;
        }
        expect(got, `fold ${off ? 'off' : 'on'}`).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'same'])));
      }
    }, 900_000);
  }
});
