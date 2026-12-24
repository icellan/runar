import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0361 (CX-BUG-144) — a .runar.java statement or field without its `;`
// terminator is refused, as javac refuses it.
//
// The defect. Several tiers ended statements with a non-reporting optional
// `;` match. Measured at HEAD 7c1b229b1 (javac/Java, TS and Python refused
// every row):
//   - Go and Rust accepted a missing `;` after an initialized local, an
//     assignment, a compound assignment, `x++`, a call statement and a
//     `return`;
//   - Zig accepted the same six;
//   - Ruby accepted a missing `;` after `return` only;
//   - Zig also accepted a field declaration without `;` (measured); Rust
//     ended a field with the same optional match (by reading; its HEAD binary
//     was not re-run for that row).
//
// The rule. The terminator is required. Each tier keeps its own wording, so
// only the verdict is pinned here (the Go tier's sentence, "expected ';'
// after <kind>", is pinned by compilers/go/frontend/
// f0361_java_missing_semicolon_test.go).
//
// What this proves, per tier, fold ON and fold OFF: each single missing
// terminator below is refused by every tier, and the same contract with every
// terminator present (including a `for` loop, whose init `;` the reused local
// declaration parser now owns) compiles to one hex in all seven tiers.
// What it does NOT prove: terminators of `package`/`import` lines (still
// optional in some tiers; no contract meaning); anything on chain.
//
// Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
// rebuilt from this source (CI pins Zig 0.16.0).

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0361-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, 'Semi.runar.java');
  writeFileSync(path, text);
  return path;
}

const SITES = ['FIELD', 'DECL', 'ASSIGN', 'COMPOUND', 'POSTFIX', 'CALL', 'RETURN'] as const;

/** The contract with the `;` at `drop` removed (none when `drop` is ''). */
const java = (drop: string) => {
  const t = (k: string) => (k === drop ? '' : ';');
  return `import runar.lang.StatefulSmartContract;
import runar.lang.annotations.Public;
import java.math.BigInteger;
import static runar.lang.Builtins.assertThat;

class Semi extends StatefulSmartContract {
    BigInteger count${t('FIELD')}

    @Public
    void inc(BigInteger a) {
        BigInteger b = this.h(a)${t('DECL')}
        for (BigInteger i = 0; i < 3; i++) {
            b = b + i${t('ASSIGN')}
        }
        this.count += b${t('COMPOUND')}
        this.count++${t('POSTFIX')}
        assertThat(a > 0)${t('CALL')}
    }

    private BigInteger h(BigInteger x) {
        return x + 1${t('RETURN')}
    }
}
`;
};

describe('F-0361: a missing .runar.java statement terminator is refused by every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const site of SITES) {
    it(`refused: missing ';' at ${site}`, () => {
      const path = write(java(site));
      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const tier of TIERS) {
        for (const off of [false, true]) {
          const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
          expected[key] = 'rejected';
          const t = off ? foldOff(tier) : tier;
          got[key] = judge(t, path).verdict === 'rejected' ? 'rejected' : `ACCEPTED: ${compileHex(t, path).slice(0, 40)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  it('control (every terminator present) compiles to one hex in all seven tiers', () => {
    const path = write(java(''));
    for (const off of [false, true]) {
      const got: Record<string, string> = {};
      let want = '';
      for (const tier of TIERS) {
        const t = off ? foldOff(tier) : tier;
        const hex = compileHex(t, path);
        if (want === '') want = hex;
        got[tier.id] = hex === want ? 'same' : `differs: ${hex.slice(0, 60)}`;
      }
      expect(want.length, `fold ${off ? 'off' : 'on'}`).toBeGreaterThan(0);
      expect(got, `fold ${off ? 'off' : 'on'}`).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'same'])));
    }
  }, 900_000);
});
