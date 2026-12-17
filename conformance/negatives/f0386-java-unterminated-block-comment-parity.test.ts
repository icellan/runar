import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0386 (CX-BUG-149) — an unterminated block comment after an otherwise
// complete .runar.java contract is refused.
//
// The defect. Measured at HEAD 7c1b229b1: TS, Go, Python, Zig and Ruby
// compiled a contract followed by `/* unterminated` (also `/* abc *`, a bare
// `/*`, and `/* a */ /* b`) to the same bytes as without it (`00ac`); their
// block-comment scans ended at end of input with no diagnostic. Rust refused
// with "unterminated block comment" (F-016) and the Java tier (javac) with
// "unclosed comment".
//
// The rule. Every tier refuses it. TS, Go, Rust, Python, Zig and Ruby report
// the shared sentence `unterminated block comment` (pinned below, at the
// opening `/*` in Go's unit test f0386_java_unterminated_block_comment_test.go);
// the Java tier keeps javac's wording, so only its verdict is pinned.
//
// What this proves, per tier, fold ON and fold OFF: the four trailing
// spellings are refused, and the contract followed by a closed comment still
// compiles to one hex in all seven tiers.
// What it does NOT prove: an unterminated comment in the middle of a contract
// (already refused everywhere for the missing closing braces it swallows; not
// pinned); anything on chain.
//
// Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
// rebuilt from this source (CI pins Zig 0.16.0).

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0386-'));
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

const CONTRACT = `import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.PubKey;
import runar.lang.types.Sig;
import static runar.lang.Builtins.assertThat;
import static runar.lang.Builtins.checkSig;

class Probe extends SmartContract {
    @Readonly PubKey pk;

    @Public
    void unlock(Sig sig) {
        assertThat(checkSig(sig, pk));
    }
}
`;

const MSG = 'unterminated block comment';
const TAILS = ['/* unterminated', '/* abc *', '/*', '/* a */ /* b'];

describe('F-0386: an unterminated trailing .runar.java block comment is refused by every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const tail of TAILS) {
    it(`refused: contract followed by ${JSON.stringify(tail)}`, () => {
      const path = write(CONTRACT + tail);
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
              ? tier.id === 'java' || r.diag.includes(MSG)
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`
              : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  it('control: a closed trailing comment compiles to one hex in all seven tiers', () => {
    const path = write(CONTRACT + '/* closed */');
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
});
