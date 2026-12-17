import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0363 (CX-BUG-148) — the .runar.java `fromHex("...")` literal fold applies
// only to a Rúnar byte-string type receiver.
//
// The defect, in all seven tiers at HEAD 7c1b229b1: the parser folded ANY
// `<receiver>.fromHex("hex")` with a string-literal argument into the bare
// byte-string literal without looking at the receiver. `Foo.fromHex("02aa")`,
// `pk.fromHex("02aa")` and `this.pk.fromHex("02aa")` all compiled to
// `7c00ad000202aa8777`, the bytes of `ByteString.fromHex("02aa")`, in every
// tier; javac would reject `Foo` (unknown) and `pk.fromHex` means a static
// call through an instance.
//
// The rule. The fold applies when the receiver is `T` or `runar.lang.types.T`
// with T one of the Rúnar byte-string types that carry a static `fromHex`
// (ByteString, PubKey, Sig, Addr, Sha256, Sha256Digest, Ripemd160, Point,
// P256Point, P384Point, SigHashPreimage, RabinSig, RabinPubKey, OpCodeType).
// Any other receiver is refused with, in every tier,
//   fromHex("...") is only supported on a Rúnar byte-string type, e.g. ByteString.fromHex("...")
//
// What this proves, per tier, fold ON and fold OFF: the BAD receivers are
// refused with that sentence, and the controls (`ByteString`, `PubKey`,
// `Sha256`, `runar.lang.types.ByteString`) still fold to the same hex in all
// seven tiers.
// Round 3 (review): the decision is made on the parsed receiver, not on the
// token before `.fromHex`: the literal fold applies only when the receiver is
// `T` or `runar.lang.types.T` written with identifiers and dots alone
// (unparenthesised anywhere). A `fromHex` call with a string-literal argument
// whose receiver fails that test is refused with the F-0363 sentence (only
// the byte-string factories take a string); any other `fromHex` call is left
// to the normal method-call path, so a user helper named `fromHex` works,
// `(this).fromHex(a)` included.
//
// Round 2: a parenthesised receiver (`(ByteString).fromHex("..")`) is refused
// with the same sentence in every tier (javac: "illegal parenthesized
// expression").
//
// What it does NOT prove: that the type named by the receiver matches its use
// (the fold still yields an untyped byte-string literal, as before); a
// non-literal `T.fromHex(x)` (refused by every tier as an unknown function,
// unchanged); anything on chain.
//
// Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
// rebuilt from this source (CI pins Zig 0.16.0).

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0363-'));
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

const java = (call: string) => `import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.PubKey;
import runar.lang.types.Sig;
import runar.lang.types.ByteString;
import java.math.BigInteger;
import static runar.lang.Builtins.assertThat;
import static runar.lang.Builtins.checkSig;

class Probe extends SmartContract {
    @Readonly PubKey pk;

    @Public
    void unlock(Sig sig, BigInteger a) {
        assertThat(checkSig(sig, pk));
        assertThat(pk.equals(${call}));
    }
}
`;

const MSG = 'fromHex("...") is only supported on a Rúnar byte-string type, e.g. ByteString.fromHex("...")';

const BAD = [
  'Foo.fromHex("02aa")',
  'pk.fromHex("02aa")',
  'this.pk.fromHex("02aa")',
  'com.example.ByteString.fromHex("02aa")',
  // Round 2 (review): a parenthesised receiver. javac refuses
  // `(ByteString).fromHex("..")` ("illegal parenthesized expression"); after
  // round 1 the Java tier refused it while TS, Go, Rust, Python and Ruby
  // dropped the parentheses and folded it.
  '(ByteString).fromHex("02aa")',
  '(runar.lang.types.ByteString).fromHex("02aa")',
  '((ByteString)).fromHex("02aa")',
  // Round 3 (review): parentheses further left in the receiver. Round 2's
  // `) . fromHex` lookahead missed these (A A A A A R).
  '(runar.lang.types).ByteString.fromHex("02aa")',
  '(runar.lang).types.ByteString.fromHex("02aa")',
  '(runar).lang.types.ByteString.fromHex("02aa")',
  '(PubKey).fromHex("02aa")',
  '(pk).fromHex("02aa")',
  '(this.pk).fromHex("02aa")',
];
const CONTROLS = [
  'ByteString.fromHex("02aa")',
  'PubKey.fromHex("02aa")',
  'Sha256.fromHex("02aa")',
  'runar.lang.types.ByteString.fromHex("02aa")',
];

/**
 * Round 3 (review): a contract with a private helper named `fromHex`. Valid
 * Java; round 2's `) . fromHex` lookahead refused `(this).fromHex(a)` in the
 * five hand-written tiers (R R R R R A) while `(this).helper(a)` compiled.
 */
const withHelper = (call: string) => `import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import java.math.BigInteger;
import static runar.lang.Builtins.assertThat;

class Probe extends SmartContract {
    @Public
    void unlock(BigInteger a) {
        assertThat(${call} > 0);
    }

    private BigInteger fromHex(BigInteger x) {
        return x + 1;
    }

    private BigInteger helper(BigInteger x) {
        return x + 1;
    }
}
`;

describe('F-0363: fromHex on a non-byte-string receiver is refused by every tier', () => {
  for (const call of ['this.fromHex(a)', '(this).fromHex(a)', '((this)).fromHex(a)', '(this).helper(a)']) {
    it(`round 3 control: a private helper call compiles to one hex in all seven tiers: ${call}`, () => {
      const path = write(withHelper(call));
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
  }

  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const call of BAD) {
    it(`refused: ${call}`, () => {
      const path = write(java(call));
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

  for (const call of CONTROLS) {
    it(`control folds to one hex in all seven tiers: ${call}`, () => {
      const path = write(java(call));
      for (const off of [false, true]) {
        const got: Record<string, string> = {};
        let want = '';
        for (const tier of TIERS) {
          const t = off ? foldOff(tier) : tier;
          const hex = compileHex(t, path);
          if (want === '') want = hex;
          got[tier.id] = hex === want ? 'same' : `differs: ${hex}`;
        }
        expect(want, `fold ${off ? 'off' : 'on'}`).toBe('7c00ad000202aa8777');
        expect(got, `fold ${off ? 'off' : 'on'}`).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'same'])));
      }
    }, 900_000);
  }
});
