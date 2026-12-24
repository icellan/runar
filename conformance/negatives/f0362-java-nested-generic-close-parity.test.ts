import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0362 (CX-BUG-145) — `>>` closing two nested .runar.java type-argument
// lists.
//
// Field, local and parameter types. The Go lexer emits one shift token for
// `>>` and its type parser and local-declaration lookahead recognised only a
// single `>`, so the adjacent and the spaced spelling of a nested FixedArray
// produced different diagnostics (fixed in compilers/go/frontend/
// parser_java.go, pinned by f0362_java_nested_generic_close_test.go). FixedArray
// does not exist on the Java surface (docs/formats/java.md), so `>>` never
// closes a VALID field or local type: every tier refuses both spellings.
//
// Array creation (round 2, review). The element type of `new T<...>[]{...}`
// was where the whitespace still decided the verdict. Measured on the round-1
// slot (verdicts ts go rust python ruby java):
//   new FixedArray<FixedArray<Sig,2>>[]{sig}    R A R R R R  (parent R R R R R R)
//   new FixedArray<FixedArray<Sig,2> >[]{sig}   A A R A A R
//   new Sig<Foo<Bar>>[]{sig1, sig2}             R A R R R A
//   new Sig<Foo<Bar> >[]{sig1, sig2}            A A A A A A
// Every accepted cell compiled the bytes of `new Sig[]{...}`: the type
// arguments were skipped. javac rejects generic array creation ("generic
// array creation"; checked with javac 21), and docs/formats/java.md says
// generic types are rejected, so the rule is to refuse type arguments after
// `new` in every tier, in both spellings, with one sentence:
//   type arguments are not supported after 'new' (generic array creation is not legal Java)
//
// What this proves, per tier, fold ON and fold OFF: neither spelling of a
// nested FixedArray field/local is accepted; every generic array creation
// below is refused with the shared sentence (the Java tier included, except
// on the FixedArray rows, which javac already refuses as a syntax error for
// the integer type argument, so only its verdict is pinned there); `>>` as
// a right shift and the non-generic `new Sig[]{...}` still compile to one hex
// everywhere.
// What it does NOT prove: identical diagnostics for the field/local rows in
// tiers other than Go (they word the two spellings differently); anything on
// chain.
//
// Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
// rebuilt from this source (CI pins Zig 0.16.0).

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0362-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, 'Gen.runar.java');
  writeFileSync(path, text);
  return path;
}

const java = (field: string, local: string) => `import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.FixedArray;
import java.math.BigInteger;
import static runar.lang.Builtins.assertThat;

class Gen extends SmartContract {
    ${field}

    @Public
    void unlock(BigInteger a) {
        ${local}
        assertThat((a >> 1) == 0);
    }
}
`;

const OK = '@Readonly FixedArray<FixedArray<BigInteger, 2>, 2> arr;';
const BAD: { name: string; text: string }[] = [
  { name: 'field FixedArray<FixedArray<BigInteger, 2>> (adjacent)', text: java('@Readonly FixedArray<FixedArray<BigInteger, 2>> arr;', '') },
  { name: 'field FixedArray<FixedArray<BigInteger, 2> > (spaced)', text: java('@Readonly FixedArray<FixedArray<BigInteger, 2> > arr;', '') },
  { name: 'local FixedArray<FixedArray<BigInteger, 2>> b (adjacent)', text: java(OK, 'FixedArray<FixedArray<BigInteger, 2>> b = this.arr;') },
  { name: 'local FixedArray<FixedArray<BigInteger, 2> > b (spaced)', text: java(OK, 'FixedArray<FixedArray<BigInteger, 2> > b = this.arr;') },
  { name: 'triple FixedArray<...<BigInteger, 2>>> (adjacent)', text: java('@Readonly FixedArray<FixedArray<FixedArray<BigInteger, 2>>> arr;', '') },
];

describe('F-0362: neither spelling of a nested-generic field or local type is accepted by any tier', () => {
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

  it('control: `>>` as a right shift compiles to one hex in all seven tiers', () => {
    const path = write(java('', ''));
    for (const off of [false, true]) {
      const got: Record<string, string> = {};
      let want = '';
      for (const tier of TIERS) {
        const t = off ? foldOff(tier) : tier;
        const hex = compileHex(t, path);
        if (want === '') want = hex;
        got[tier.id] = hex === want ? 'same' : `differs: ${hex}`;
      }
      expect(want, `fold ${off ? 'off' : 'on'}`).toBe('519991');
      expect(got, `fold ${off ? 'off' : 'on'}`).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'same'])));
    }
  }, 900_000);
});

const NEW_MSG = "type arguments are not supported after 'new' (generic array creation is not legal Java)";

const multisig = (newSig: string) => `import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.PubKey;
import runar.lang.types.Sig;
import static runar.lang.Builtins.assertThat;
import static runar.lang.Builtins.checkMultiSig;

class Gen extends SmartContract {
    @Readonly PubKey pk1;
    @Readonly PubKey pk2;

    @Public
    void unlock(Sig sig1, Sig sig2) {
        assertThat(checkMultiSig(${newSig}{sig1, sig2}, new PubKey[]{this.pk1, this.pk2}));
    }
}
`;

describe('F-0362 round 2: generic array creation is refused by every tier in both spellings', () => {
  const NEW_BAD = [
    'new FixedArray<FixedArray<Sig,2>>[]',
    'new FixedArray<FixedArray<Sig,2> >[]',
    'new Sig<Foo<Bar>>[]',
    'new Sig<Foo<Bar> >[]',
    'new Sig<Bar>[]',
    'new Sig<Foo<Bar<Baz>>>[]',
  ];
  for (const e of NEW_BAD) {
    it(`refused: ${e}{sig1, sig2}`, () => {
      const path = write(multisig(e));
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
              ? r.diag.includes(NEW_MSG) || (tier.id === 'java' && e.startsWith('new FixedArray'))
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
              : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  it('control: new Sig[]{sig1, sig2} compiles to one hex in all seven tiers', () => {
    const path = write(multisig('new Sig[]'));
    for (const off of [false, true]) {
      const got: Record<string, string> = {};
      let want = '';
      for (const tier of TIERS) {
        const t = off ? foldOff(tier) : tier;
        const hex = compileHex(t, path);
        if (want === '') want = hex;
        got[tier.id] = hex === want ? 'same' : `differs: ${hex}`;
      }
      expect(want.length, `fold ${off ? 'off' : 'on'}`).toBeGreaterThan(0);
      expect(got, `fold ${off ? 'off' : 'on'}`).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'same'])));
    }
  }, 900_000);
});
