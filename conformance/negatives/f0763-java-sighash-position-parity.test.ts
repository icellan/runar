import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0763 (CX-BUG-157) — a .runar.java `@Sighash` that annotates no method is
// refused wherever it is written.
//
// `@Sighash("FLAGS")` is the native spelling of the `@sighash` directive and
// only means something on a public method. On a field or the constructor
// every tier already refused it with the lost-directive message. Measured at
// HEAD 7528822c0:
//   S1 on the class: all seven tiers compiled `00ac` and dropped it;
//   S2 on a parameter: TS, Go, Rust, Python, Zig and Java compiled `00ac`;
//      Ruby refused (it refuses every parameter annotation, "expected type
//      name, got "@"");
//   S3 on a local declaration: the Java tier compiled `00a06900ac`; the other
//      six refused (an annotation is not a statement in their grammars).
//
// The rule. Every tier refuses S1 and S2 with the lost-directive message
//   @sighash directive is not attached to any method and would be silently ignored; ...
// pinned for all seven tiers on S1, for all but Ruby on S2 (Ruby's generic
// refusal is kept), and for the Java tier on S3 (the six others refuse it
// as a syntax error).
//
// What this proves, per tier, fold ON and fold OFF: S1, S2 and S3 are
// refused as above; the control, `@Sighash("ALL|FORKID")` on the public
// method, compiles to one hex in all seven. What it does NOT prove:
// `@EmbedAlways` in the same positions (not changed here); the other eight
// formats.
//
// Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
// rebuilt from this source (CI pins Zig 0.16.0).

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0763-'));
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

const ANN = '@Sighash("ALL|FORKID")';
const java = (classAnn: string, unlock: string) => `import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.annotations.Sighash;
import runar.lang.types.PubKey;
import runar.lang.types.Sig;
import java.math.BigInteger;
import static runar.lang.Builtins.assertThat;
import static runar.lang.Builtins.checkSig;

${classAnn}class Probe extends SmartContract {
    @Readonly PubKey pk;
    Probe(PubKey pk) { super(pk); this.pk = pk; }
    ${unlock}
}
`;

const PLAIN = '@Public\n    void unlock(Sig sig) { assertThat(checkSig(sig, pk)); }';
const LOST = '@sighash directive is not attached to any method and would be silently ignored';

const BAD: { name: string; text: string; pinned: (tier: string) => boolean }[] = [
  { name: 'S1: @Sighash on the class', text: java(`${ANN}\n`, PLAIN), pinned: () => true },
  {
    name: 'S2: @Sighash on a parameter',
    text: java('', `@Public\n    void unlock(${ANN} Sig sig) { assertThat(checkSig(sig, pk)); }`),
    pinned: (t) => t !== 'ruby',
  },
  {
    name: 'S3: @Sighash on a local',
    text: java('', `@Public\n    void unlock(Sig sig, BigInteger a) { ${ANN} BigInteger b = a; assertThat(b > 0); assertThat(checkSig(sig, pk)); }`),
    pinned: (t) => t === 'java',
  },
];

describe('F-0763: a .runar.java @Sighash that annotates no method is refused by every tier', () => {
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
          got[key] =
            r.verdict === 'rejected'
              ? !c.pinned(tier.id) || r.diag.includes(LOST)
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
              : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  it('control compiles to one hex in all seven tiers: @Sighash on the public method', () => {
    const path = write(java('', `@Public\n    ${ANN}\n    void unlock(Sig sig) { assertThat(checkSig(sig, pk)); }`));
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
