import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0385 (CX-BUG-146) — an unsized .runar.java bracket pair needs its `]`.
//
// The defect was Go-only. Measured at HEAD 7c1b229b1 on the
// conformance/tests/multisig-verify-fused contract:
//   - `new Sig[{sig1, sig2}` and `new Sig[ {sig1, sig2}`: Go compiled the
//     same bytes as `new Sig[]{sig1, sig2}`
//     (`7b7b00000000557a557a52567a567a567a53af00a0`); TS, Rust, Python, Zig,
//     Ruby and Java refused;
//   - a field `@Readonly PubKey[ pk3;`: Go compiled it as a PubKey field (same
//     bytes); the other six refused.
// Fixed in compilers/go/frontend/parser_java.go (the Go sentence is pinned by
// f0385_java_array_bracket_test.go); the other tiers keep their own wording,
// so only the verdict is pinned here.
//
// What this proves, per tier, fold ON and fold OFF: the three rows are
// refused by every tier, and the unmodified contract still compiles to one
// hex in all seven tiers.
// What it does NOT prove: the separate leniency that Go and Zig accept a
// well-formed bare array field type `PubKey[] pk3;` while the other five
// refuse it (CL-BUG-308's trailing-`[]` point, open, not this item); anything
// on chain.

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0385-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, 'MultiSigVerifyFused.runar.java');
  writeFileSync(path, text);
  return path;
}

const java = (field3: string, newSig: string) => `import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.Bigint;
import runar.lang.types.PubKey;
import runar.lang.types.Sig;

import static runar.lang.Builtins.assertThat;
import static runar.lang.Builtins.checkMultiSig;

class MultiSigVerifyFused extends SmartContract {

    @Readonly PubKey pk1;
    @Readonly PubKey pk2;
    @Readonly ${field3} pk3;

    MultiSigVerifyFused(PubKey pk1, PubKey pk2, PubKey pk3) {
        super(pk1, pk2, pk3);
        this.pk1 = pk1;
        this.pk2 = pk2;
        this.pk3 = pk3;
    }

    @Public
    void unlock(Sig sig1, Sig sig2, Bigint amount) {
        assertThat(checkMultiSig(
            ${newSig}{sig1, sig2},
            new PubKey[]{this.pk1, this.pk2, this.pk3}));
        assertThat(amount.gt(Bigint.ZERO));
    }
}
`;

const BAD: { name: string; text: string }[] = [
  { name: 'new Sig[{sig1, sig2}', text: java('PubKey', 'new Sig[') },
  { name: 'new Sig[ {sig1, sig2}', text: java('PubKey', 'new Sig[ ') },
  { name: 'field @Readonly PubKey[ pk3;', text: java('PubKey[', 'new Sig[]') },
];

describe('F-0385: a missing `]` in a .runar.java array type or creation is refused by every tier', () => {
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
          got[key] = judge(t, path).verdict === 'rejected' ? 'rejected' : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  it('control (new Sig[]{sig1, sig2}) compiles to one hex in all seven tiers', () => {
    const path = write(java('PubKey', 'new Sig[]'));
    for (const off of [false, true]) {
      const got: Record<string, string> = {};
      let want = '';
      for (const tier of TIERS) {
        const t = off ? foldOff(tier) : tier;
        const hex = compileHex(t, path);
        if (want === '') want = hex;
        got[tier.id] = hex === want ? 'same' : `differs: ${hex}`;
      }
      expect(want, `fold ${off ? 'off' : 'on'}`).toBe('7b7b00000000557a557a52567a567a567a53af00a0');
      expect(got, `fold ${off ? 'off' : 'on'}`).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'same'])));
    }
  }, 900_000);
});
