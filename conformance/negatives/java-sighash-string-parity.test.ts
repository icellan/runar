import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex } from './tier-harness.js';

// The argument of `@Sighash` on .runar.java is one string literal without
// escapes or tabs, in every tier.
//
// The Java tier took the string after javac had decoded and folded it, so an
// octal escape, `"ALL|" + "FORKID"` or a text block compiled there and nowhere
// else. In the other direction TS, Go, Rust and Ruby decoded `\t`, `\n` and `\r`
// and trimmed them, while Python and Zig refused them. A decoded and a typed tab
// look the same to those four, so a typed tab is refused as well.
//
// What this proves, per tier: the refused rows are refused as a malformed
// `@sighash`, a text block is refused, and the plain spellings compile to one script.
//
// Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
// rebuilt from this source (CI pins Zig 0.16.0).

const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'java-sighash-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(arg: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, 'P.runar.java');
  writeFileSync(
    path,
    `import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Sighash;
import runar.lang.types.SigHashPreimage;
import static runar.lang.Builtins.assertThat;
import static runar.lang.Builtins.checkPreimage;

class P extends SmartContract {
    @Public
    @Sighash(${arg})
    void go(SigHashPreimage p) { assertThat(checkPreimage(p)); }
}
`,
  );
  return path;
}

const REFUSED = [
  '"ALL|FORKID\\174ANYONECANPAY"',
  '"\\101LL|FORKID"',
  '"ALL|\\sFORKID"',
  '"ALL|\\tFORKID"',
  '"ALL|FORKID\\n"',
  '"\\rALL|FORKID"',
  '"ALL|\tFORKID"',
  '"ALL|" + "FORKID"',
  '"ALL|FORKID" + ""',
  '"" + "ALL|FORKID"',
];

const all = (v: string) => Object.fromEntries(TIERS.map((t) => [t.id, v]));

describe('@Sighash on .runar.java takes one plain string literal, in every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const arg of REFUSED) {
    it(`refused: @Sighash(${JSON.stringify(arg)})`, () => {
      const path = write(arg);
      const got: Record<string, string> = {};
      for (const tier of TIERS) {
        const r = judge(tier, path);
        got[tier.id] =
          r.verdict !== 'rejected'
            ? 'ACCEPTED'
            : r.diag.includes('@sighash: malformed directive')
              ? 'refused'
              : `refused with wrong diagnostic: ${r.diag.slice(-240)}`;
      }
      expect(got).toEqual(all('refused'));
    }, 900_000);
  }

  // The six hand-written lexers stop at the line break: an unterminated string.
  it('refused: a text block', () => {
    const path = write('"""\n    ALL|FORKID"""');
    expect(Object.fromEntries(TIERS.map((t) => [t.id, judge(t, path).verdict]))).toEqual(all('rejected'));
  }, 900_000);

  it('compiles the plain spellings to one script', () => {
    const scripts = new Set<string>();
    for (const arg of ['"ALL|FORKID"', '" ALL | FORKID "', '"ALL|FORKID" /* c */']) {
      const path = write(arg);
      for (const tier of TIERS) scripts.add(compileHex(tier, path));
    }
    expect(scripts.size).toBe(1);
    expect([...scripts][0]).toMatch(/^[0-9a-f]+$/);
  }, 900_000);
});
