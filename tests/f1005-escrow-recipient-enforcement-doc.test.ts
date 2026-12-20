/**
 * F-1005 (CX-DOC-033): the Escrow sources said release "releases funds to the
 * seller" and refund "refunds funds to the buyer".
 *
 * What the code does: release asserts checkSig(sellerSig, seller) and
 * checkSig(arbiterSig, arbiter); refund asserts the same for the buyer. Neither
 * body contains an output, amount or recipient predicate. Whether the funds go
 * to the seller or the buyer is decided by the transaction the signers sign
 * (a signature commits to the outputs only through the sighash type it uses),
 * so the signers build and verify the payout transaction.
 *
 * Proves: (1) compiling the TypeScript Escrow yields no add_output /
 * add_raw_output node in either method, i.e. the contract really has no output
 * predicate; (2) in the seven formats that carry the prose, release and refund
 * are documented as authorizing a spend INTENDED for the named party, say the
 * contract does not enforce the payee, and say who builds and verifies the
 * payout; (3) the Ruby spec says its examples run with mock keys and check no
 * payout.
 * Does not prove: what any given signature's sighash type commits to, or that
 * signers do verify the payout. Zig and Ruby contract sources carry no prose
 * and cannot gain lines without shifting source locations.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compile } from '../packages/runar-compiler/src/index.js';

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

describe('F-1005: Escrow does not claim to enforce the payee', () => {
  it('compiled release and refund commit no output', () => {
    const r = compile(read('examples/ts/escrow/Escrow.runar.ts'), { fileName: 'Escrow.runar.ts' });
    expect(r.success).toBe(true);
    for (const name of ['release', 'refund']) {
      const m = r.anf!.methods.find((x) => x.name === name)!;
      const kinds = new Set(m.body.map((b) => b.value.kind));
      expect(kinds.has('add_output'), name).toBe(false);
      expect(kinds.has('add_raw_output'), name).toBe(false);
    }
  });

  for (const path of SOURCES) {
    it(`${path}: authorizes a spend, does not enforce the payee`, () => {
      const text = normalize(read(path));
      expect(text).not.toMatch(/to release funds to the seller/);
      expect(text).not.toMatch(/to refund funds to the buyer/);
      expect(text).not.toMatch(/Release escrowed funds to the seller/);
      expect(text).not.toMatch(/Refund escrowed funds to the buyer/);
      expect(text).toMatch(/the contract does not enforce the seller as payee/);
      expect(text).toMatch(/the contract does not enforce the buyer as payee/);
      expect(text).toMatch(/the signers build and verify the payout transaction/);
    });
  }

  it('examples/ruby/escrow/escrow_spec.rb: says the examples run on mock keys and check no payout', () => {
    expect(normalize(read('examples/ruby/escrow/escrow_spec.rb'))).toMatch(/do not check any payout/);
  });

  // Round 2: the Ruby and Zig contract sources carry no prose, so the note is a trailer after the last line of code.
  for (const path of ['examples/ruby/escrow/Escrow.runar.rb', 'examples/zig/escrow/Escrow.runar.zig']) {
    it(`${path}: trailer says release and refund authorize a spend and the payee is not enforced`, () => {
      const text = normalize(read(path));
      expect(text).toMatch(/the contract does not enforce the seller as payee/);
      expect(text).toMatch(/the contract does not enforce the buyer as payee/);
      expect(text).toMatch(/the signers build and verify the payout transaction/);
    });
  }
});
