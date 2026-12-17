import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0358 (CX-BUG-141) — an ordinary .runar.java method named `constructor`
// is not the constructor.
//
// `constructor` is the AST name every tier gives the real constructor (the
// member spelled with the class name). An ordinary method spelled
// `constructor` collided with it, and the seven tiers disagreed about what it
// meant. Measured at HEAD 7c1b229b1:
//   K1 no explicit constructor + `void constructor(PubKey pk) { super(pk);
//      this.pk = pk; assertThat(false); }`: Go and Python INSTALLED the method
//      body as the constructor and compiled `7c00ac77`; the other five
//      refused it (readonly write outside the constructor);
//   K2 explicit constructor + private `void constructor(BigInteger x)`: Go
//      and Python refused it ("more than one constructor"), TS, Rust, Zig,
//      Ruby and Java accepted `7c00ac77`;
//   K3 a `@Public void constructor(Sig s)` spending method: TS, Rust, Ruby
//      and Java silently DROPPED the public method (`7c00ac77`, one method,
//      no dispatch), Zig kept it as a second spending path
//      (`76009c637500ac67519d7c00ac7768`), Go and Python refused it.
// javac accepts all three (`constructor` is an ordinary identifier).
//
// The rule. Every tier refuses an ordinary method named `constructor` at its
// declaration with
//   a method named 'constructor' is not allowed in .runar.java; declare the constructor with the class name
// pinned for all seven tiers. The Go tier additionally keeps the
// constructor/method distinction through class assembly instead of
// re-deriving it from the name.
//
// What this proves, per tier, fold ON and fold OFF: K1, K2 and K3 are refused
// with the shared sentence, and the controls (the same contracts with the
// method renamed `ctorHelper` / `spend2`, and K1 with the body moved into a
// real `Probe(PubKey pk)` constructor) compile to one hex in all seven tiers.
// What it does NOT prove: methods named `constructor` in the other eight
// formats (not probed here); anything on chain.
//
// Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
// rebuilt from this source (CI pins Zig 0.16.0).

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0358-'));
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

const java = (members: string) => `import runar.lang.SmartContract;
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
    void unlock(Sig sig, BigInteger a) {
        assertThat(checkSig(sig, pk));
    }
}
`;

const CTOR = `
    Probe(PubKey pk) {
        super(pk);
        this.pk = pk;
    }
`;

const K1 = (name: string) => `
    void ${name}(PubKey pk) {
        super(pk);
        this.pk = pk;
        assertThat(false);
    }
`;
const K2 = (name: string) => `${CTOR}
    void ${name}(BigInteger x) {
        assertThat(x > 0);
    }
`;
const K3 = (name: string) => `
    @Public
    void ${name}(Sig s) {
        assertThat(checkSig(s, pk));
    }
`;

const MSG = "a method named 'constructor' is not allowed in .runar.java; declare the constructor with the class name";

const BAD: { name: string; text: string }[] = [
  { name: 'K1: no constructor, void constructor(PubKey pk) { super(pk); ... assertThat(false); }', text: java(K1('constructor')) },
  { name: 'K2: explicit constructor + private void constructor(BigInteger x)', text: java(K2('constructor')) },
  { name: 'K3: @Public void constructor(Sig s) spending method', text: java(K3('constructor')) },
];

describe('F-0358: an ordinary .runar.java method named `constructor` is refused by every tier', () => {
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
              ? r.diag.includes(MSG)
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
              : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  const CONTROLS: { name: string; text: string; hex?: string }[] = [
    { name: 'K1 body as the real Probe(PubKey pk) constructor', text: java(CTOR), hex: '7c00ac77' },
    { name: 'K2 with the method renamed ctorHelper', text: java(K2('ctorHelper')), hex: '7c00ac77' },
    { name: 'K3 with the method renamed spend2 (two spending paths)', text: java(CTOR + K3('spend2')) },
  ];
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
        if (c.hex) expect(want, `fold ${off ? 'off' : 'on'}`).toBe(c.hex);
        expect(got, `fold ${off ? 'off' : 'on'}`).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'same'])));
      }
    }, 900_000);
  }
});
