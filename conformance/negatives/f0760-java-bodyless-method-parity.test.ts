import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0760 (CX-BUG-154) — a .runar.java method must have a body.
//
// A semicolon-only method declaration (`void helper(BigInteger x);`) has no
// body. Measured at HEAD 7528822c0: B1, a private bodyless helper CALLED from
// `unlock`, compiled to `7c00ac77` in TS, Go, Zig and Java (the call became a
// no-op) while Rust, Python and Ruby refused it at the `;`. A bodyless
// `@Public` method or a bodyless `abstract boolean` helper was refused by
// every tier, but only by later passes ("must end with an assert() call",
// "does not return a value on every path"). javac refuses all of them
// ("missing method body, or declare abstract" / an abstract method in a
// non-abstract class).
//
// The rule. Every tier refuses a bodyless method at its `;` with
//   method '<name>' has no body; a .runar.java method must be declared with a body
// pinned for all seven tiers on B1, B2 and B3.
//
// What this proves, per tier, fold ON and fold OFF: B1 (private helper,
// called), B2 (private helper, uncalled) and B3 (`@Public` method) are
// refused with the shared sentence; B4 (`abstract boolean` helper) is refused
// by every tier (Python refuses the `abstract` member modifier itself, so the
// sentence is not pinned there); the control, B1 with the helper given the
// body `{ }`, compiles to one hex in all seven. What it does NOT prove: the
// other eight formats; anything on chain.
//
// Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
// rebuilt from this source (CI pins Zig 0.16.0).

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0760-'));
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

const java = (members: string, call = '') => `import runar.lang.SmartContract;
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
${members}
    @Public
    void unlock(Sig sig, BigInteger a) { ${call}assertThat(checkSig(sig, pk)); }
}
`;

const msg = (name: string) => `method '${name}' has no body; a .runar.java method must be declared with a body`;

const BAD: { name: string; text: string; method: string; pinAll: boolean }[] = [
  { name: 'B1: private void helper(BigInteger x); called from unlock', text: java('    void helper(BigInteger x);', 'helper(a); '), method: 'helper', pinAll: true },
  { name: 'B2: private void helper(BigInteger x); uncalled', text: java('    void helper(BigInteger x);'), method: 'helper', pinAll: true },
  { name: 'B3: @Public void spend(Sig s);', text: java('    @Public\n    void spend(Sig s);'), method: 'spend', pinAll: true },
  { name: 'B4: abstract boolean check(BigInteger x);', text: java('    abstract boolean check(BigInteger x);'), method: 'check', pinAll: false },
];

describe('F-0760: a bodyless .runar.java method is refused by every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of BAD) {
    it(`refused: ${c.name}`, () => {
      const path = write(c.text);
      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const tier of TIERS) {
        for (const off of [false, true]) {
          const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
          expected[key] = 'rejected';
          const t = off ? foldOff(tier) : tier;
          const r = judge(t, path);
          const pin = c.pinAll || tier.id !== 'python';
          got[key] =
            r.verdict === 'rejected'
              ? !pin || r.diag.includes(msg(c.method))
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
              : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  it('control compiles to one hex in all seven tiers: B1 with the body { }', () => {
    const path = write(java('    void helper(BigInteger x) { }', 'helper(a); '));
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
    }
  }, 900_000);
});
