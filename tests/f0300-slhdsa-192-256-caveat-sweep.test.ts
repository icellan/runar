/**
 * F-0300: the SLH-DSA 192/256 "SHA-256-only, not FIPS 205" caveat sweep.
 *
 * verifySLHDSA_SHA2_{192s,192f,256s,256f} hash with SHA-256 throughout in all
 * seven compilers (emitSLHHmsg always emits OP_SHA256). FIPS 205 uses SHA-512
 * for those parameter sets, which Bitcoin Script cannot express (#137), so a
 * standard SLH-DSA-SHA2-192/256 signature does not verify. GK-DOC-008
 * (tests/gk-doc-008-slhdsa-192-256-not-fips.test.ts) swept the first set of
 * docs; this file covers the remaining places the audit found still calling
 * the six functions FIPS 205 without the caveat:
 *   - docs/formats/{go,move,rust,typescript}.md, docs/testing-guide.md,
 *     spec/grammar.md
 *   - the TS / Go / Java SLH-DSA codegen headers and the comment above the
 *     H_msg emitter (which labelled the SHA-256 MGF1 formula "FIPS 205
 *     §11.2.1" for every parameter set)
 *   - the 192s/192f/256s/256f example contract headers in every format
 *
 * Proves: each listed file carries the SHA-256-only / not-FIPS-205 / #137
 * wording, and the three over-claiming sentences are gone.
 * Does not prove: that the wording is true (the opcode fact is pinned by the
 * codegen tests and by docs/language-reference.md), nor anything about the
 * Rust / Python / Ruby / Zig codegen comments, which carry the same
 * over-claim and are outside this item's file list.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

const CAVEAT = [/SHA-256-only/, /not FIPS 205/, /#137/];

function expectCaveat(label: string, text: string): void {
  for (const re of CAVEAT) {
    expect(text, `${label}: missing ${re}`).toMatch(re);
  }
}

describe('F-0300: user docs carry the 192/256 caveat', () => {
  for (const doc of [
    'docs/formats/go.md',
    'docs/formats/move.md',
    'docs/formats/rust.md',
    'docs/formats/typescript.md',
    'docs/testing-guide.md',
    'spec/grammar.md',
  ]) {
    it(`${doc}: SHA-256-only, not FIPS 205, #137`, () => {
      expectCaveat(doc, read(doc));
    });
  }

  it('docs/formats/typescript.md: no line puts 192/256 and an unqualified FIPS 205 together', () => {
    const bad = read('docs/formats/typescript.md')
      .split('\n')
      .filter((l) => /verifySLHDSA/.test(l) && /192|256/.test(l) && /FIPS 205/.test(l) && !/not FIPS 205/.test(l));
    expect(bad).toEqual([]);
  });

  it('docs/testing-guide.md: the verifySLHDSA_SHA2_* row does not claim the actual FIPS 205 verifier for all six sets', () => {
    const row = read('docs/testing-guide.md')
      .split('\n')
      .find((l) => l.startsWith('| `verifySLHDSA_SHA2_*`'));
    expect(row).toBeDefined();
    expect(row).not.toMatch(/actual FIPS 205 verifier/);
    expect(row).toMatch(/SHA-256-only/);
  });
});

describe('F-0300: codegen comments do not call the SHA-256 formula FIPS 205 for 192/256', () => {
  const CODEGEN: Array<{ file: string; hmsg: RegExp; hmsgFn: RegExp; header: RegExp }> = [
    {
      file: 'packages/runar-compiler/src/passes/slh-dsa-codegen.ts',
      hmsg: /8\. Hmsg/,
      hmsgFn: /function emitSLHHmsg\(/,
      header: /\*\/\s*\nimport /,
    },
    {
      file: 'compilers/go/codegen/slh_dsa.go',
      hmsg: /8\. Hmsg/,
      hmsgFn: /func emitSLHHmsg\(/,
      header: /\npackage codegen/,
    },
    {
      file: 'compilers/java/src/main/java/runar/compiler/codegen/SlhDsa.java',
      hmsg: /10\. Hmsg/,
      hmsgFn: /private static void emitSlhHmsg\(/,
      header: /\npublic final class SlhDsa/,
    },
  ];

  for (const { file, hmsg, hmsgFn, header } of CODEGEN) {
    it(`${file}: file header carries the caveat`, () => {
      const text = read(file);
      const end = text.search(header);
      expect(end, `${file}: header terminator not found`).toBeGreaterThan(-1);
      expectCaveat(`${file} header`, text.slice(0, end));
    });

    it(`${file}: the H_msg comment block names the 192/256 exception`, () => {
      const text = read(file);
      const start = text.search(hmsg);
      const end = text.search(hmsgFn);
      expect(start, `${file}: H_msg section not found`).toBeGreaterThan(-1);
      expect(end, `${file}: H_msg emitter not found`).toBeGreaterThan(start);
      const block = text.slice(start, end);
      expectCaveat(`${file} H_msg comment`, block);
    });
  }

  it('SlhDsa.java: the header no longer calls all six sets "FIPS 205 SHA2 parameter sets"', () => {
    expect(read('compilers/java/src/main/java/runar/compiler/codegen/SlhDsa.java')).not.toMatch(
      /Six FIPS 205 SHA2 parameter sets/,
    );
  });
});

describe('F-0300: the 192/256 example contracts carry the caveat in their header', () => {
  const FILES: string[] = [];
  const fmts: Array<[string, string]> = [
    ['ts', 'runar.ts'],
    ['sol', 'runar.sol'],
    ['move', 'runar.move'],
    ['go', 'runar.go'],
    ['rust', 'runar.rs'],
    ['python', 'runar.py'],
    ['zig', 'runar.zig'],
    ['ruby', 'runar.rb'],
  ];
  for (const set of ['192s', '192f', '256s', '256f']) {
    for (const [dir, ext] of fmts) {
      FILES.push(
        `examples/${dir}/post-quantum-slhdsa-naive-INSECURE-${set}/PostQuantumSLHDSANaiveInsecure${set}.${ext}`,
      );
    }
    FILES.push(
      `examples/java/src/main/java/runar/examples/post-quantum-slhdsa-naive-INSECURE-${set}/PostQuantumSLHDSANaiveInsecure${set}.runar.java`,
    );
  }

  it('covers 36 example files', () => {
    expect(FILES).toHaveLength(36);
  });

  for (const f of FILES) {
    it(`${f}`, () => {
      // The header is the leading comment block, ahead of the first code line.
      const lines = read(f).split('\n');
      const head = lines.slice(0, 70).join('\n');
      expectCaveat(f, head);
    });
  }
});

// ---------------------------------------------------------------------------
// Round 2 (review of the first commit): the same over-claim in the other four
// compilers' H_msg comments, in three package READMEs, and the decompiler
// templates manifest that embeds the edited example sources verbatim.
// Still unproven: that the Zig comment edit compiles (zig ast-check only).
// ---------------------------------------------------------------------------
describe('F-0300 round 2: Rust / Python / Ruby / Zig H_msg comments name the 192/256 exception', () => {
  for (const file of [
    'compilers/rust/src/codegen/slh_dsa.rs',
    'compilers/python/runar_compiler/codegen/slh_dsa.py',
    'compilers/ruby/lib/runar_compiler/codegen/slh_dsa.rb',
    'compilers/zig/src/passes/helpers/pq_emitters.zig',
  ]) {
    it(`${file}: the H_msg comment carries the caveat`, () => {
      const text = read(file);
      const start = text.search(/FIPS 205 Section 11\.2\.1[^\n]*\n/);
      expect(start, `${file}: H_msg comment not found`).toBeGreaterThan(-1);
      const end = text.slice(start).search(/CAT: R \|\| pkSeed \|\| pkRoot/);
      expect(end, `${file}: H_msg body not found`).toBeGreaterThan(-1);
      expectCaveat(`${file} H_msg comment`, text.slice(start, start + end));
    });
  }
});

describe('F-0300 round 2: package READMEs do not call all six sets FIPS 205', () => {
  for (const file of [
    'packages/runar-compiler/README.md',
    'packages/runar-go/README.md',
    'packages/runar-py/README.md',
  ]) {
    it(`${file}: no six-set FIPS 205 claim, and the caveat is present`, () => {
      const text = read(file);
      const bad = text
        .split('\n')
        .map((l, i) => ({ l, n: i + 1 }))
        .filter(({ l }) => /FIPS 205/.test(l) && !/not FIPS 205/i.test(l) && !/128/.test(l));
      expect(bad.map(({ l, n }) => `${file}:${n}: ${l.trim()}`)).toEqual([]);
      expectCaveat(file, text);
    });
  }
});

describe('F-0300 round 2: decompiler templates manifest matches the edited example sources', () => {
  it('every embedded 192/256 SLH-DSA TS example source equals the file it came from', () => {
    const data = JSON.parse(read('packages/decompiler/templates-data.json'));
    const entries = data.entries.filter((e: any) =>
      /examples\/ts\/post-quantum-slhdsa-naive-INSECURE-(192|256)[sf]\//.test(e.origin),
    );
    expect(entries).toHaveLength(4);
    for (const e of entries) {
      expect(e.source, e.origin).toBe(read(e.origin));
    }
  });
});
