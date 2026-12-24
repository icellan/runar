import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

// F-0758 (CX-BUG-150) — a .runar.java file declares exactly one class.
//
// Every tier parsed the contract class and stopped at its closing brace, so
// whatever followed it was silently discarded. Measured at HEAD 7528822c0: a
// second contract class `Other` (whose only method is `assertThat(false)`)
// after `Probe`, and a trailing `interface H {}`, compiled to `00ac` in all
// seven tiers, the bytes of `Probe` alone. javac accepts both (several
// top-level types per compilation unit), but a Rúnar source is one contract
// class per file and the extra declaration reached no tier's compiler.
//
// The rule. Every tier refuses the first token after the contract class's
// closing brace that is not a stray `;` (javac's empty declaration) with
//   only one class declaration is allowed in a .runar.java file; nothing may follow the contract class
// pinned for all seven tiers.
//
// Round 2 (review): a declaration BEFORE the contract class was not refused
// everywhere either. At 32734ac23 the Ruby tier compiled `interface H {}`,
// `enum M { A }`, `@interface Q {}` and `record R(int x) {}` ahead of the
// contract to `00ac`, and the Zig tier's top-level loop skipped them by
// reading; TS, Go, Rust, Python and Java refused them. Ruby and Zig now
// refuse any token ahead of `class` other than package, imports, annotations
// and modifiers ("expected class declaration, got ..."). The other tiers'
// words differ, so those rows are verdict-only.
//
// What this proves, per tier, fold ON and fold OFF: a second contract class,
// a trailing interface and a trailing enum are refused with the shared
// sentence; a leading interface, enum, annotation type or record is refused
// by every tier; and the controls (the contract alone, and the contract
// followed by a stray `;`) compile to one hex (`00ac`) in all seven tiers.
// What it does NOT prove: the other eight formats; anything on chain.
//
// Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
// rebuilt from this source (CI pins Zig 0.16.0).

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0758-'));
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
    Probe(PubKey pk) { super(pk); this.pk = pk; }
    @Public
    void unlock(Sig sig) { assertThat(checkSig(sig, pk)); }
}
`;

const OTHER = `
class Other extends SmartContract {
    @Readonly PubKey pk;
    Other(PubKey pk) { super(pk); this.pk = pk; }
    @Public
    void unlock(Sig sig) { assertThat(false); }
}
`;

const MSG = 'only one class declaration is allowed in a .runar.java file; nothing may follow the contract class';

const HEADER_END = CONTRACT.indexOf('class Probe');
const leading = (decl: string) => CONTRACT.slice(0, HEADER_END) + decl + '\n' + CONTRACT.slice(HEADER_END);

const LEADING: { name: string; text: string }[] = [
  { name: 'a leading interface', text: leading('interface H {}') },
  { name: 'a leading enum', text: leading('enum M { A }') },
  { name: 'a leading annotation type', text: leading('@interface Q {}') },
  { name: 'a leading record', text: leading('record R(int x) {}') },
];

const BAD: { name: string; text: string }[] = [
  { name: 'a second contract class', text: CONTRACT + OTHER },
  { name: 'a trailing interface', text: CONTRACT + 'interface H {}\n' },
  { name: 'a trailing enum', text: CONTRACT + 'enum Mode { A, B }\n' },
  { name: 'a stray `;` then a second class', text: CONTRACT + ';\n' + OTHER },
];

describe('F-0758: a .runar.java file declares exactly one class in every tier', () => {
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

  for (const c of LEADING) {
    it(`refused (verdict): ${c.name}`, () => {
      const path = write(c.text);
      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const tier of TIERS) {
        for (const off of [false, true]) {
          const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
          expected[key] = 'rejected';
          const t = off ? foldOff(tier) : tier;
          const r = judge(t, path);
          got[key] = r.verdict === 'rejected' ? 'rejected' : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  const CONTROLS: { name: string; text: string }[] = [
    { name: 'the contract alone', text: CONTRACT },
    { name: 'the contract followed by a stray `;`', text: CONTRACT + ';\n' },
  ];
  for (const c of CONTROLS) {
    it(`control compiles to 00ac in all seven tiers: ${c.name}`, () => {
      const path = write(c.text);
      for (const off of [false, true]) {
        const got: Record<string, string> = {};
        for (const tier of TIERS) {
          const t = off ? foldOff(tier) : tier;
          const hex = compileHex(t, path);
          got[tier.id] = hex === '00ac' ? 'same' : `differs: ${hex}`;
        }
        expect(got, `fold ${off ? 'off' : 'on'}`).toEqual(Object.fromEntries(TIERS.map((t) => [t.id, 'same'])));
      }
    }, 900_000);
  }
});
