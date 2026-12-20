/**
 * F-1006 (CX-DOC-034): the Escrow sources promised "no single party can act
 * alone" while the constructor stores the three supplied keys with no
 * distinctness check (nothing in the script or the compiler adds one).
 *
 * What the code does: the locking script checks signatures against the three
 * configured keys. If one party controls two of the keys (or the same key is
 * passed for two roles), that party alone satisfies release or refund. The
 * two-party guarantee therefore rests on the buyer, seller and arbiter keys
 * being distinct and independently controlled, which only the deployer can
 * ensure.
 *
 * Proves: (1) the compiled TypeScript Escrow accepts a deployment where all
 * three roles are the same key and a single signature then satisfies both
 * checkSig calls of release (so the doc caveat is a real one, not hypothetical);
 * (2) in the seven formats that carry the prose, the closing paragraph names
 * distinct, independently controlled keys as the precondition, says the
 * constructor does not check it, and tells the deployer to verify it.
 * Does not prove: that any deployment path in the SDKs enforces distinctness
 * (none does; adding that would be a behaviour change and is not part of this
 * item). Zig and Ruby contract sources carry no prose and cannot gain lines
 * without shifting source locations.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TestContract, ALICE, signTestMessage } from '../packages/runar-testing/src/index.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

/** Strip comment leaders and collapse whitespace so wording matches however a format wraps it. */
function normalize(src: string): string {
  return src
    .split('\n')
    .map((l) => l.replace(/^\s*(\/\/\/?|\/\*\*|\*\/|\*|#)\s?/, ''))
    .join(' ')
    .replace(/\s+/g, ' ');
}

const SOURCES = [
  'examples/ts/escrow/Escrow.runar.ts',
  'examples/go/escrow/Escrow.runar.go',
  'examples/rust/escrow/Escrow.runar.rs',
  'examples/python/escrow/Escrow.runar.py',
  'examples/sol/escrow/Escrow.runar.sol',
  'examples/move/escrow/Escrow.runar.move',
  'examples/java/src/main/java/runar/examples/escrow/Escrow.runar.java',
];

describe('F-1006: Escrow states the distinct, independently controlled keys assumption', () => {
  it('a deployment with one key in all three roles lets that key satisfy release alone', () => {
    const src = read('examples/ts/escrow/Escrow.runar.ts');
    const c = TestContract.fromSource(src, {
      buyer: ALICE.pubKey,
      seller: ALICE.pubKey,
      arbiter: ALICE.pubKey,
    });
    const sig = signTestMessage(ALICE.privKey);
    expect(c.call('release', { sellerSig: sig, arbiterSig: sig }).success).toBe(true);
  });

  for (const path of SOURCES) {
    it(`${path}: the two-party guarantee is conditional on distinct keys`, () => {
      const text = normalize(read(path));
      expect(text).not.toMatch(/no single party can act alone\./);
      expect(text).not.toMatch(/This prevents unilateral action by either party/);
      expect(text).toMatch(/with three DISTINCT, independently controlled keys no single party can spend alone/);
      expect(text).toMatch(/The constructor does not check that buyer, seller and arbiter differ/);
      expect(text).toMatch(/Verify distinctness and independent control of the three keys when deploying/);
    });
  }

  // Round 2: the Ruby and Zig sources carry no prose, so the precondition is a trailer after the last line of code.
  for (const path of ['examples/ruby/escrow/Escrow.runar.rb', 'examples/zig/escrow/Escrow.runar.zig']) {
    it(`${path}: trailer states the distinct-keys precondition`, () => {
      const text = normalize(read(path));
      expect(text).toMatch(/with three DISTINCT, independently controlled keys no single party can spend alone/);
      expect(text).toMatch(/The constructor does not check that buyer, seller and arbiter differ/);
      expect(text).toMatch(/Verify distinctness and independent control of the three keys when deploying/);
    });
  }

  it('docs/formats/solidity.md: the escrow summary carries the precondition and the payee caveat', () => {
    const text = normalize(read('docs/formats/solidity.md'));
    expect(text).not.toMatch(/preventing unilateral action by either the buyer or the seller/);
    expect(text).toMatch(/With three distinct, independently controlled keys the arbiter must co-sign every spend/);
    expect(text).toMatch(/does not check that the keys differ/);
    expect(text).toMatch(/does not enforce who is paid/);
  });
});
