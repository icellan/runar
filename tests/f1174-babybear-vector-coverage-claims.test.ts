/**
 * F-1174: the BabyBear regtest integration tests ran about 47 of the 829
 * Plonky3 vectors but were titled "validates 187 addition vectors on regtest"
 * (the full file size), and their comments said "Full vector coverage runs in
 * codegen/script_correctness_test.go" while nothing there ran the BabyBear
 * base-field vectors.
 *
 * What this proves (textual): (1) every vector-count title in
 * integration/ts/babybear-vectors.test.ts reports the subset it actually runs,
 * through selectRepresentative(), alongside the file total; (2) the Go
 * script-correctness file the comments point at defines the four base-field
 * script tests (the behaviour is checked by `go test ./codegen -run TestBBField`).
 *
 * What this does NOT prove: that those Go tests pass, or that the TS tests run
 * (they need a regtest node).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

const ROOT = resolve(__dirname, '..');
const tsTest = readFileSync(join(ROOT, 'integration', 'ts', 'babybear-vectors.test.ts'), 'utf8');
const goScript = readFileSync(join(ROOT, 'compilers', 'go', 'codegen', 'script_correctness_test.go'), 'utf8');

describe('F-1174 BabyBear vector coverage claims', () => {
  it('every vector-count title reports the subset size next to the total', () => {
    const titles = [...tsTest.matchAll(/it\(`([^`]*\$\{[^`]*vectors\.length[^`]*)`/g)].map((m) => m[1]!);
    expect(titles.length).toBe(4);
    for (const title of titles) {
      expect(title, title).toMatch(/selectRepresentative\(vf\.vectors\)\.length/);
      expect(title, title).toMatch(/\$\{vf\.vectors\.length\}/);
      expect(title, title).toMatch(/\bof\b/);
    }
  });

  it('the Go script-correctness file the comments cite runs the BabyBear base-field vectors', () => {
    for (const name of ['TestBBFieldAdd_Script', 'TestBBFieldSub_Script', 'TestBBFieldMul_Script', 'TestBBFieldInv_Script']) {
      expect(goScript).toContain(`func ${name}(`);
    }
  });
});
