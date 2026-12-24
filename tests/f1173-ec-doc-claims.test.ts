/**
 * F-1173 (CL-DOC-071): stale or false EC documentation in the ECDemo examples
 * and the EC codegen docstrings.
 *
 * The docs said ecMul is "roughly 1,500 bytes" with a "256-iteration" loop and
 * ecAdd "roughly 800 bytes"; measured with the Go compiler, a contract with a
 * single ecMul (or ecMulGen) is about 424 KB, one with a single ecAdd about
 * 25 KB, and the ladder runs 257 iterations (compilers/go/codegen/ec.go).
 * They also said "for any scalar k, k * G must be a valid curve point"
 * (false for k = 0 mod n: ecMulGen returns the point at infinity, which
 * ecOnCurve rejects) and that ecModReduce's result is "always non-negative"
 * (false for a negative modulus: OP_MOD takes the dividend's sign).
 *
 * Proves: (1) the two behaviours the corrected prose now states, on the TS
 * interpreter; (2) none of the stale phrases remains in the ECDemo sources
 * (ts, go, rs, py, rb), the Ruby / Python test titles that repeated the claim,
 * or the Go / Rust ladder docstrings; (3) the corrected figures are present.
 * Does not prove: the 424 KB / 25 KB figures (measured once with the Go
 * compiler; they drift if the codegen changes), nor behaviour in other tiers.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TestContract } from 'runar-testing';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (rel: string): string => readFileSync(join(ROOT, rel), 'utf8');

const ECDEMO = [
  'examples/ts/ec-demo/ECDemo.runar.ts',
  'examples/go/ec-demo/ECDemo.runar.go',
  'examples/rust/ec-demo/ECDemo.runar.rs',
  'examples/python/ec-demo/ECDemo.runar.py',
  'examples/ruby/ec-demo/ECDemo.runar.rb',
];

describe('F-1173: behaviour the corrected docs state', () => {
  const source = read('examples/ts/ec-demo/ECDemo.runar.ts');
  const Gx = '79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798';
  const Gy = '483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8';
  const EC_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;

  it('control: a scalar that is not a multiple of n gives an on-curve point', () => {
    const c = TestContract.fromSource(source, { pt: Gx + Gy });
    expect(c.call('checkMulGenOnCurve', { scalar: 42n }).success).toBe(true);
  });

  it('ecMulGen(n) is the point at infinity, which ecOnCurve rejects', () => {
    const c = TestContract.fromSource(source, { pt: Gx + Gy });
    expect(c.call('checkMulGenOnCurve', { scalar: EC_N }).success).toBe(false);
  });

  it('ecModReduce is non-negative for a positive modulus only', () => {
    const c = TestContract.fromSource(source, { pt: Gx + Gy });
    expect(c.call('checkModReduce', { value: -7n, modulus: 5n, expected: 3n }).success).toBe(true);
    // A negative modulus keeps the dividend's sign: ((7 % -5) + -5) % -5 = -3.
    expect(c.call('checkModReduce', { value: 7n, modulus: -5n, expected: -3n }).success).toBe(true);
  });
});

describe('F-1173: stale EC documentation is gone', () => {
  const stale = [
    /roughly 1,500 bytes/,
    /roughly 800 bytes/,
    /~1,500 bytes/,
    /~800 bytes/,
    /256-iteration/,
    /For any scalar k, k \* G must be a valid curve point/,
    /always non-negative/,
  ];
  for (const rel of ECDEMO) {
    it(`${rel} carries none of the stale claims and states 257 iterations`, () => {
      const text = read(rel);
      for (const re of stale) expect(text, `${rel} ${re}`).not.toMatch(re);
      expect(text).toMatch(/257-iteration/);
    });
  }

  it('the Ruby spec titles and the Python docstring no longer say every scalar multiple is on the curve', () => {
    for (const [rel, re] of [
      ['examples/ruby/ec-demo/ec_demo_spec.rb', /any scalar multiple of G lies on the curve/],
      ['examples/ruby/ec-primitives/ec_primitives_spec.rb', /any scalar multiple of G lies on the curve/],
      ['examples/python/ec-demo/test_ec_demo.py', /Even very large scalars produce valid curve points/],
    ] as const) {
      expect(read(rel), rel).not.toMatch(re);
    }
  });

  it('the Go and Rust EmitEcMul docstrings count 257 iterations, not 256', () => {
    expect(read('compilers/go/codegen/ec.go')).not.toMatch(/Uses 256-iteration double-and-add/);
    expect(read('compilers/rust/src/codegen/ec.rs')).not.toMatch(/Uses 256-iteration double-and-add/);
  });
});

// Round 2: the same stale claims in the sibling tiers' codegen docstrings, the
// ANF EC optimizer headers, the decompiler fingerprint note and the builtin docs.
describe('F-1173 round 2: sibling-tier and optimizer comments', () => {
  const files = [
    'compilers/python/runar_compiler/codegen/ec.py',
    'compilers/ruby/lib/runar_compiler/codegen/ec.rb',
    'packages/runar-compiler/src/optimizer/anf-ec.ts',
    'compilers/rust/src/frontend/anf_optimize.rs',
    'packages/decompiler/src/fingerprints.ts',
    'packages/runar-lang/src/builtins.ts',
    'packages/runar-lang/README.md',
    'docs/language-reference.md',
  ];
  const stale = [
    /Uses 256-iteration double-and-add/,
    /saves ~1500 bytes/,
    /saves ~800 bytes/,
    /`ecMul` is ~1500 bytes/,
    /256-iteration double-and-add/,
  ];
  for (const rel of files) {
    it(`${rel} carries none of the stale ladder-size claims`, () => {
      const text = read(rel).replace(/\s*\n\s*(\*|\/\/\/?|#|\/\/!)?\s*/g, ' ');
      for (const re of stale) expect(text, `${rel} ${re}`).not.toMatch(re);
    });
  }
});
