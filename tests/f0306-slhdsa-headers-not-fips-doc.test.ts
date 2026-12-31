/**
 * F-0306 (AG-GAP-001): the 192/256 SLH-DSA sets are a SHA-256-only variant in
 * all seven emitters and verifiers (#137), but several codegen and runtime file
 * headers still introduced the whole file as "FIPS 205" with no qualification.
 *
 * Proves: each listed file header that names FIPS 205 also says the 192/256
 * sets are not FIPS 205 and cites #137, and the Ruby README row does the same.
 * Does not prove: anything about the emitted script (comments only). GK-DOC-008
 * covers the user-facing docs.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const read = (p: string) => readFileSync(resolve(__dirname, '..', p), 'utf8');
const flat = (s: string) => s.replace(/^\s*(\/\/!|\/\/|\*|#)\s?/gm, '').replace(/\s+/g, ' ');
const CAVEAT = /192s\/192f\/256s\/256f sets are a SHA-256-only variant, not FIPS 205[^]*#137/;

const HEADERS = [
  'compilers/python/runar_compiler/codegen/slh_dsa.py',
  'compilers/ruby/lib/runar_compiler/codegen/slh_dsa.rb',
  'compilers/rust/src/codegen/slh_dsa.rs',
  'packages/runar-go/slh_dsa.go',
  'packages/runar-rs/src/slh_dsa.rs',
  'packages/runar-rb/lib/runar/slh_dsa.rb',
  'packages/runar-testing/src/crypto/slh-dsa.ts',
  'packages/runar-java/src/main/java/runar/lang/runtime/SlhDsa.java',
];

describe('F-0306: SLH-DSA file headers do not present 192/256 as FIPS 205', () => {
  it.each(HEADERS)('%s', (path) => {
    const header = flat(read(path).split('\n').slice(0, 30).join('\n'));
    expect(header).toMatch(/FIPS 205/);
    expect(header).toMatch(CAVEAT);
  });

  it('runar-rb: the builtins comment and the README row carry the caveat', () => {
    expect(flat(read('packages/runar-rb/lib/runar/builtins.rb'))).toMatch(CAVEAT);
    const row = read('packages/runar-rb/README.md').split('\n').find((l) => l.includes('examples/ruby/post-quantum-wallet/)'));
    expect(row).toMatch(/192\/256 are not FIPS 205 \(#137\)/);
  });
});
