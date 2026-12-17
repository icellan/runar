import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0340 (Java tier, CX-BUG-152) + F-0359 (Go tier, CX-BUG-142) — a `static`
// field in a .runar.java contract is not a contract property.
//
// The defect, in all seven tiers at HEAD 7c1b229b1: every .runar.java
// frontend diagnosed `static` on methods only (N-050) and turned a static
// field into an ordinary instance property. Measured before the fix, every
// tier accepted:
//   - `@Readonly static PubKey pk;` with no explicit constructor, which became
//     a synthesized constructor parameter (`00ac`, the same bytes as the
//     non-static control);
//   - `static BigInteger count;` in a StatefulSmartContract, which became a
//     mutable state field;
//   - `@Readonly static BigInteger k = BigInteger.valueOf(7);` beside an
//     explicit constructor, which became an initialized property (`7c00ad579c`).
// javac accepts all three (the field lives on the class), so the Rúnar
// meaning silently differed from the Java meaning.
//
// The rule. Every tier refuses the field declaration with the same sentence:
//   static fields are not allowed in Rúnar contracts; field '<f>' is declared static
// That sentence is pinned for all seven tiers.
//
// What this proves, per tier, fold ON and fold OFF: the spellings below are
// refused with the shared sentence, and the controls (the same contracts with
// `static` removed) compile to one hex in all seven tiers, so the rows are
// refused for `static` and nothing else.
// What it does NOT prove: .runar.ts static properties (dropped by design,
// F-0176, not refused); an annotation written after the modifiers
// (`private static @Readonly PubKey pk;`), whose general acceptance differs
// across tiers independently of `static`; anything on chain.
//
// Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
// rebuilt from this source (CI pins Zig 0.16.0).

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0340-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, 'StaticF.runar.java');
  writeFileSync(path, text);
  return path;
}

const HDR = `import runar.lang.SmartContract;
import runar.lang.StatefulSmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.PubKey;
import runar.lang.types.Sig;
import java.math.BigInteger;
import static runar.lang.Builtins.assertThat;
import static runar.lang.Builtins.checkSig;
`;

/** No explicit constructor: the field is the only constructor-parameter source. */
const noCtor = (field: string) => `${HDR}
class StaticF extends SmartContract {
    ${field}

    @Public
    void unlock(Sig sig) {
        assertThat(checkSig(sig, pk));
    }
}
`;

const withCtor = (field: string) => `${HDR}
class StaticF extends SmartContract {
    @Readonly PubKey pk;
    ${field}

    StaticF(PubKey pk) {
        super(pk);
        this.pk = pk;
    }

    @Public
    void unlock(Sig sig, BigInteger a) {
        assertThat(checkSig(sig, pk));
        assertThat(a == k);
    }
}
`;

const stateful = (field: string) => `${HDR}
class StaticF extends StatefulSmartContract {
    ${field}

    @Public
    void inc() {
        this.count = this.count + BigInteger.ONE;
    }
}
`;

const MSG = (f: string) => `static fields are not allowed in Rúnar contracts; field '${f}' is declared static`;

const BAD: { name: string; text: string; field: string }[] = [
  { name: 'no constructor: @Readonly static PubKey pk; (synthesized ctor param)', text: noCtor('@Readonly static PubKey pk;'), field: 'pk' },
  { name: 'no constructor: static final PubKey pk;', text: noCtor('static final PubKey pk;'), field: 'pk' },
  { name: 'no constructor: private static PubKey pk;', text: noCtor('private static PubKey pk;'), field: 'pk' },
  { name: 'stateful: static BigInteger count; (state field)', text: stateful('static BigInteger count;'), field: 'count' },
  {
    name: 'explicit constructor: @Readonly static BigInteger k = BigInteger.valueOf(7);',
    text: withCtor('@Readonly static BigInteger k = BigInteger.valueOf(7);'),
    field: 'k',
  },
];

describe('F-0340 / F-0359: a static .runar.java field is refused by every tier', () => {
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
              ? r.diag.includes(MSG(c.field))
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
              : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  const CONTROLS: { name: string; text: string; hex?: string }[] = [
    { name: 'no constructor: @Readonly PubKey pk;', text: noCtor('@Readonly PubKey pk;'), hex: '00ac' },
    { name: 'stateful: BigInteger count;', text: stateful('BigInteger count;') },
    {
      name: 'explicit constructor: @Readonly BigInteger k = BigInteger.valueOf(7);',
      text: withCtor('@Readonly BigInteger k = BigInteger.valueOf(7);'),
      hex: '7c00ad579c',
    },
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
