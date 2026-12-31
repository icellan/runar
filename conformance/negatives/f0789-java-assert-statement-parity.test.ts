import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0789 (CL-BUG-278) — the Java `assert` keyword statement is not Rúnar's
// assertion.
//
// docs/formats/java.md: "Java does not have a first-class assertion statement
// in the Rúnar subset — always use the `assertThat(...)` form". javac reads
// `assert c;` as an AssertTree and a JVM evaluates it only under `-ea`, so a
// native-Java run of the contract skips it. Measured at HEAD 21ea6b853:
// `assert (x == target);` compiled to `76009c7c009c77` in TS, Go, Rust,
// Python, Ruby and Zig (read as a call to the builtin `assert`), while the
// Java tier refused it with "unsupported statement kind ASSERT"; `assert
// flag;` was taken as a local `flag` of type `assert` ("must have an
// initializer"), and `assert x == target;` failed with "expected ';'".
//
// The rule. Every tier refuses the statement with
//   the Java 'assert' statement is not supported in Rúnar contracts; use assertThat(...)
// pinned for all seven tiers.
//
// What this proves, per tier, fold ON and fold OFF: the parenthesized, bare,
// binary and message-carrying forms are refused with the shared sentence; the
// control (`assertThat(...)`) compiles to one hex in all seven tiers.
// What it does NOT prove: the other eight formats; anything on chain.
//
// Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
// rebuilt from this source (CI pins Zig 0.16.0).

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0789-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, 'JAssert.runar.java');
  writeFileSync(path, text);
  return path;
}

const src = (stmt: string) => `import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.Bigint;
import static runar.lang.Builtins.assertThat;

class JAssert extends SmartContract {
    @Readonly Bigint target;
    JAssert(Bigint target) { super(target); this.target = target; }
    @Public
    void unlock(Bigint x) {
        boolean flag = x == target;
        ${stmt}
    }
}
`;

const MSG = "the Java 'assert' statement is not supported in Rúnar contracts; use assertThat(...)";

const BAD = ['assert (x == target);', 'assert(flag);', 'assert flag;', 'assert x == target;', 'assert x == target : "m";'];

describe('F-0789: the Java assert statement is refused in every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const stmt of BAD) {
    it(`refused: ${stmt}`, () => {
      const path = write(src(stmt));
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

  it('control: assertThat(flag) compiles to one hex in all seven tiers', () => {
    const path = write(src('assertThat(flag);'));
    for (const off of [false, true]) {
      const got: Record<string, string> = {};
      for (const tier of TIERS) {
        const t = off ? foldOff(tier) : tier;
        got[tier.id] = compileHex(t, path);
      }
      const first = Object.values(got)[0];
      expect(first, `fold ${off ? 'off' : 'on'}`).toMatch(/^[0-9a-f]+$/);
      expect(got, `fold ${off ? 'off' : 'on'}`).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, first])));
    }
  }, 900_000);
});
