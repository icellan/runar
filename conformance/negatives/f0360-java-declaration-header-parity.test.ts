import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0360 (CX-BUG-143) — tokens in a .runar.java declaration header are
// parsed, not skipped.
//
// The defect. Several tiers skipped tokens in a declaration header up to the
// next `{` instead of parsing them. Measured at HEAD 7c1b229b1 (javac, i.e.
// the Java tier, refuses every BAD row):
//   - `void unlock(Sig sig) foo {` / `Probe(PubKey pk) junk {`: Go and Rust
//     accepted (`7c00ac77`), the other five refused;
//   - `throws {`, `throws Foo bar {`, `throws Foo, {`: TS, Go, Rust, Zig and
//     Ruby accepted; Python refused (it refused every `throws`);
//   - `implements {`, `implements Foo bar {`, `implements Foo, {`: TS, Go,
//     Rust, Python and Zig accepted; Ruby refused.
//
// The rule, following javac: after a method's or constructor's parameter list
// only an optional `throws T, U` (comma-separated, optionally dot-qualified
// type names) may precede the body; `implements` takes a non-empty
// comma-separated list of (optionally qualified, optionally generic) type
// names. Anything else is refused. Each tier keeps its own syntax-error
// wording, so only the verdict is pinned here (the Go tier's sentence is
// pinned by compilers/go/frontend/f0360_java_header_tokens_test.go).
//
// As part of the same rule, Python now ACCEPTS a well-formed `throws` clause
// (javac does, and so did the six other tiers) and Ruby accepts dot-qualified
// names in it, so the `throws` controls below compile in all seven tiers.
//
// What this proves, per tier, fold ON and fold OFF: every BAD row is refused,
// and the controls (no clause; `throws Exception` on a method and on the
// constructor; `throws Foo, java.lang.Bar`; `implements Foo`;
// `implements Foo, Bar`; `implements java.io.Serializable`) compile to one hex
// in all seven tiers.
// Round 2 (review): the type arguments of an `implements` type are parsed as
// a type-argument list (optionally qualified names, nested arguments, `?`
// with an optional `extends`/`super` bound, `[]`), and any other token, an
// empty list, an unclosed list or a surplus closer (`>>` / `>>>` count as two
// / three closers) is refused. Ruby, which refused every generic
// `implements`, now accepts a well-formed one, so the generic controls below
// compile in all seven tiers.
//
// Round 2 also adds a deep-nesting row (security review): see below.
//
// What it does NOT prove: `implements Foo<Bar>.Inner` and `throws @A Foo`
// (valid Java, refused by the hand-written tiers, accepted by the Java tier);
// keywords used as type names (`throws throws`); anything on chain.
//
// Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
// rebuilt from this source (CI pins Zig 0.16.0).

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0360-'));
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

/** `impl` follows `extends SmartContract`, `ctor` / `method` follow the parameter lists. */
const java = (impl: string, ctor: string, method: string) => `import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.PubKey;
import runar.lang.types.Sig;
import static runar.lang.Builtins.assertThat;
import static runar.lang.Builtins.checkSig;

class Probe extends SmartContract ${impl}{
    @Readonly PubKey pk;

    Probe(PubKey pk) ${ctor}{
        super(pk);
        this.pk = pk;
    }

    @Public
    void unlock(Sig sig) ${method}{
        assertThat(checkSig(sig, pk));
    }
}
`;

const BAD: { name: string; text: string }[] = [
  { name: 'stray identifier after method params: ) foo {', text: java('', '', 'foo ') },
  { name: 'stray identifier after constructor params: ) junk {', text: java('', 'junk ', '') },
  { name: 'empty throws: throws {', text: java('', '', 'throws ') },
  { name: 'throws Foo bar {', text: java('', '', 'throws Foo bar ') },
  { name: 'throws Foo, {', text: java('', '', 'throws Foo, ') },
  { name: 'constructor throws Foo bar {', text: java('', 'throws Foo bar ', '') },
  { name: 'empty implements: implements {', text: java('implements ', '', '') },
  { name: 'implements Foo bar {', text: java('implements Foo bar ', '', '') },
  { name: 'implements Foo, {', text: java('implements Foo, ', '', '') },
  // Round 2: the first-round `<...>` skipper counted angle brackets and
  // stepped over everything else, braces included. Measured on the round-1
  // slot (verdicts ts go rust python ruby java): the first three were
  // A A A A R R (refused by all six before round 1), the next five
  // A A A A R R, the last two A R R R R R.
  { name: 'implements Foo<class Bar { } > {', text: java('implements Foo<class Bar { } > ', '', '') },
  { name: 'implements Foo<Bar> , Baz<void unlock() { }> {', text: java('implements Foo<Bar> , Baz<void unlock() { }> ', '', '') },
  { name: 'implements Foo<{> {', text: java('implements Foo<{> ', '', '') },
  { name: 'implements Foo<; 1+2 > {', text: java('implements Foo<; 1+2 > ', '', '') },
  { name: 'implements Foo<Bar>> {', text: java('implements Foo<Bar>> ', '', '') },
  { name: 'implements Foo<>> {', text: java('implements Foo<>> ', '', '') },
  { name: 'implements Foo<1+2> {', text: java('implements Foo<1+2> ', '', '') },
  { name: 'implements Foo<Bar;> {', text: java('implements Foo<Bar;> ', '', '') },
  { name: 'implements Foo<Bar>>> {', text: java('implements Foo<Bar>>> ', '', '') },
  { name: 'implements Foo<Bar<Baz>>> {', text: java('implements Foo<Bar<Baz>>> ', '', '') },
  { name: 'implements Foo<> {', text: java('implements Foo<> ', '', '') },
  { name: 'implements Foo<Bar {', text: java('implements Foo<Bar ', '', '') },
];

/** Round 2 (security review): 100000 nested type-argument lists. */
const DEEP = 100_000;
const DEEP_IMPL = `implements ${'A<'.repeat(DEEP)}A${'>'.repeat(DEEP)} `;
const NESTING_MSG = 'source nesting depth exceeds MAX_SOURCE_NESTING';

describe('F-0360: malformed .runar.java declaration headers are refused by every tier', () => {
  // Round 2 (security review): the round-2 type-argument parser recurses once
  // per nested `<`; without the F-213 nesting cap a deep `implements A<A<...`
  // overflowed the stack (a crash, not a diagnostic). Every hand-written tier
  // now counts that recursion with its parse-nesting counter and refuses with
  // its standard nesting sentence; the Java tier (javac) refuses on its own.
  it(`refused cleanly (no crash): implements with ${DEEP} nested type-argument lists`, () => {
    const path = write(java(DEEP_IMPL, '', ''));
    const got: Record<string, string> = {};
    const expected: Record<string, string> = {};
    for (const tier of TIERS) {
      const key = tier.id;
      expected[key] = 'rejected';
      let v: string;
      try {
        const r = judge(tier, path);
        v = r.verdict === 'rejected'
          ? tier.id === 'java' || r.diag.includes(NESTING_MSG)
            ? 'rejected'
            : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
          : 'ACCEPTED';
      } catch (e) {
        v = `BROKEN: ${String(e).slice(0, 200)}`;
      }
      got[key] = v;
    }
    expect(got).toEqual(expected);
  }, 900_000);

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

  const CONTROLS: { name: string; text: string }[] = [
    { name: 'no clauses', text: java('', '', '') },
    { name: 'method throws Exception', text: java('', '', 'throws Exception ') },
    { name: 'constructor and method throws Exception', text: java('', 'throws Exception ', 'throws Exception ') },
    { name: 'throws Foo, java.lang.Bar', text: java('', '', 'throws Foo, java.lang.Bar ') },
    { name: 'implements Foo', text: java('implements Foo ', '', '') },
    { name: 'implements Foo, Bar', text: java('implements Foo, Bar ', '', '') },
    { name: 'implements java.io.Serializable', text: java('implements java.io.Serializable ', '', '') },
    // Round 2: well-formed type arguments (Ruby used to refuse every one).
    { name: 'implements Foo<Bar>', text: java('implements Foo<Bar> ', '', '') },
    { name: 'implements Foo<Bar<Baz>> (adjacent closers)', text: java('implements Foo<Bar<Baz>> ', '', '') },
    { name: 'implements Foo<Bar<Baz<Q>>> (three adjacent closers)', text: java('implements Foo<Bar<Baz<Q>>> ', '', '') },
    { name: 'implements Foo<? extends Bar>, Baz<? super Q[], ?>', text: java('implements Foo<? extends Bar>, Baz<? super Q[], ?> ', '', '') },
    { name: 'implements a.b.Foo<c.D, E>', text: java('implements a.b.Foo<c.D, E> ', '', '') },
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
        expect(want, `fold ${off ? 'off' : 'on'}`).toBe('00ac');
        expect(got, `fold ${off ? 'off' : 'on'}`).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'same'])));
      }
    }, 900_000);
  }
});
