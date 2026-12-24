import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, compileHex, type Tier } from './tier-harness.js';

// F-0759 (CX-BUG-153) — a .runar.java method spelled with the class name is an
// ordinary method, not the constructor.
//
// Java declares a constructor without a return type, so `void Probe(...)` in
// class `Probe` is an ordinary method. javac names the real constructor
// `<init>`; the Java tier ALSO took any member named after the class as the
// constructor. Measured at HEAD 7528822c0:
//   M1 real constructor + private `void Probe(BigInteger x)` (uncalled): TS,
//      Go, Rust, Python, Zig and Ruby compile `00ac`; Java refused ("Probe has
//      more than one constructor");
//   M2 no constructor + `@Public void Probe(Sig s) { assertThat(false); }`:
//      the six compile the two-method dispatch
//      `76009c6375007767519d00ac68`; Java installed the method as the
//      constructor and refused it (no super() call, property not assigned);
//   M3 M1 with `unlock` calling `Probe(a)`: the six inline it to
//      `00a06900ac`; Java refused as in M1.
//
// The rule (javac's): only a member with no return type is the constructor.
// The Java tier now classifies by javac's `<init>` name alone.
//
// What this proves, per tier, fold ON and fold OFF: M1, M2 and M3 compile in
// all seven tiers to the pinned hex above (a refusal fails the row, which is
// the Java tier's pre-fix behaviour, so the rows are not vacuous). What it
// does NOT prove: anything on chain; the other eight formats.
//
// Locally the Zig rows run the stale binary; they already agree.

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0759-'));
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

const java = (members: string, unlock = 'void unlock(Sig sig) { assertThat(checkSig(sig, pk)); }') => `import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.PubKey;
import runar.lang.types.Sig;
import java.math.BigInteger;
import static runar.lang.Builtins.assertThat;
import static runar.lang.Builtins.checkSig;

class Probe extends SmartContract {
    @Readonly PubKey pk;
${members}
    @Public
    ${unlock}
}
`;

const CTOR = '    Probe(PubKey pk) { super(pk); this.pk = pk; }\n';
const HELPER = '    void Probe(BigInteger x) { assertThat(x > 0); }\n';

const CASES: { name: string; text: string; hex: string }[] = [
  { name: 'M1: real constructor + private void Probe(BigInteger x)', text: java(CTOR + HELPER), hex: '00ac' },
  {
    name: 'M2: @Public void Probe(Sig s) spending method, no constructor',
    text: java('    @Public\n    void Probe(Sig s) { assertThat(false); }\n'),
    hex: '76009c6375007767519d00ac68',
  },
  {
    name: 'M3: M1 with unlock calling Probe(a)',
    text: java(CTOR + HELPER, 'void unlock(Sig sig, BigInteger a) { Probe(a); assertThat(checkSig(sig, pk)); }'),
    hex: '00a06900ac',
  },
];

describe('F-0759: a .runar.java method named after the class is an ordinary method in every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of CASES) {
    it(`compiles to ${c.hex} in all seven tiers: ${c.name}`, () => {
      const path = write(c.text);
      for (const off of [false, true]) {
        const got: Record<string, string> = {};
        for (const tier of TIERS) {
          const t = off ? foldOff(tier) : tier;
          let hex: string;
          try {
            hex = compileHex(t, path);
          } catch (e) {
            hex = `REFUSED: ${String((e as Error).message).slice(-240)}`;
          }
          got[tier.id] = hex === c.hex ? 'same' : `differs: ${hex}`;
        }
        expect(got, `fold ${off ? 'off' : 'on'}`).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'same'])));
      }
    }, 900_000);
  }
});
