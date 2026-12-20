/**
 * F-0867: two stale SLH-DSA comments.
 *
 * - The Java 128f example's Javadoc named SHA2-128s while the class, the static
 *   import and `spend` all use verifySLHDSA_SHA2_128f.
 * - conformance/script_execution_test.go described 256f as "digestLen=44>32,
 *   a=8, max offset+a=15<=16". After F-034 the 256f set is (n=32, h=68, d=17,
 *   a=9, k=35), so the digest is ceil(35*9/8) + ceil(64/8) + ceil(4/8) = 49
 *   bytes and the largest FORS bit offset is 7, so offset+a = 16.
 *
 * Proves: in every Java post-quantum-slhdsa-naive-INSECURE* example the
 * parameter-set label in the class Javadoc agrees with the builtin `spend`
 * calls; the 256f line of the script_execution_test.go table quotes the
 * parameters in packages/runar-compiler/src/passes/slh-dsa-codegen.ts.
 * Does not prove: the rest of that comment's history (which bug hit which
 * set before the fix) or that other formats' Javadoc-equivalents are right.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const JAVA = join(ROOT, 'examples/java/src/main/java/runar/examples');

describe('F-0867: SLH-DSA example prose', () => {
  const dirs = readdirSync(JAVA).filter((d) => /^post-quantum-slhdsa-naive-INSECURE-\d+[sf]$/.test(d));

  it('finds the five parameter-set examples', () => {
    expect(dirs.length).toBe(5);
  });

  for (const d of dirs) {
    it(`${d}: Javadoc label matches the builtin spend() calls`, () => {
      const src = readFileSync(join(JAVA, d, readdirSync(join(JAVA, d)).find((f) => f.endsWith('.runar.java'))!), 'utf8');
      const called = src.match(/verifySLHDSA_SHA2_(\d+[sf])\(msg/)![1]!;
      const doc = src.slice(src.indexOf('/**\n * PostQuantum'), src.indexOf('*/', src.indexOf('/**\n * PostQuantum')));
      const labels = [...doc.matchAll(/SHA2-(\d+[sf])/g)].map((m) => m[1]);
      expect(labels.length).toBeGreaterThan(0);
      for (const l of labels) expect(l, `${d}: Javadoc names SHA2-${l}, spend calls SHA2_${called}`).toBe(called);
    });
  }

  it('script_execution_test.go quotes the current 256f parameters', () => {
    const go = readFileSync(join(ROOT, 'conformance/script_execution_test.go'), 'utf8');
    const line = go.split('\n').find((l) => /^\/\/\s+256f: bug 1 only/.test(l))!;
    expect(line, '256f table line not found').toBeTruthy();
    expect(line).toContain('digestLen=49');
    expect(line).toContain('a=9');
    expect(line).not.toContain('digestLen=44');
    const ts = readFileSync(join(ROOT, 'packages/runar-compiler/src/passes/slh-dsa-codegen.ts'), 'utf8');
    expect(ts).toContain("'SHA2_256f': slhMk(32, 68, 17, 9, 35)");
  });
});
