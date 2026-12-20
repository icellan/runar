/**
 * F-0931: the TS SchnorrZKP and ShiftOps examples carry safety warnings that
 * the eight other-format ports of the same fixtures dropped.
 *
 *   - SchnorrZKP: the proof is REPLAYABLE (a bearer credential not bound to the
 *     spending transaction) and nonce reuse leaks the key.
 *   - ShiftOps: `<<` / `>>` operate on raw bytes and can leave a NON-minimal
 *     result that aborts every numeric read on chain.
 *
 * Proves: the TS source still carries each warning (premise), and every other
 * format's port of the same fixture says it too (the words REPLAYABLE and
 * "nonce reuse" for SchnorrZKP; "non-minimal" for ShiftOps). A port that loses
 * a warning, or a new format added without one, fails here.
 * Does not prove: that the wording is complete, or anything about the other
 * examples the finding names (Anyone, R1K1Wallet, CovenantVault): their TS
 * sources carry no warning to copy (no `anyone` example exists; the
 * r1-k1-wallet and covenant-vault TS headers contain none), so there is nothing
 * to pin for them.
 * The warnings sit AFTER the last code line of each port: the sources are
 * conformance inputs, and a line added before code would shift every IR
 * sourceLoc / analyzer-golden line.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runTriModalExecution } from '../packages/runar-testing/src/oracle/tri-modal-execution.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');
/** Comment wrapping and backticks collapsed, so a wrapped sentence matches. */
const flat = (s: string) => s.replace(/`/g, '').replace(/\s*\n\s*(\/\/\/?|\*|#)?\s*/g, ' ');

const portsOf = (dir: string, base: string): Array<[string, string]> => [
  ['ts', `examples/ts/${dir}/${base}.runar.ts`],
  ['sol', `examples/sol/${dir}/${base}.runar.sol`],
  ['move', `examples/move/${dir}/${base}.runar.move`],
  ['go', `examples/go/${dir}/${base}.runar.go`],
  ['rust', `examples/rust/${dir}/${base}.runar.rs`],
  ['python', `examples/python/${dir}/${base}.runar.py`],
  ['zig', `examples/zig/${dir}/${base}.runar.zig`],
  ['ruby', `examples/ruby/${dir}/${base}.runar.rb`],
  ['java', `examples/java/src/main/java/runar/examples/${dir}/${base}.runar.java`],
];

describe('F-0931: SchnorrZKP ports carry the TS warnings', () => {
  for (const [fmt, file] of portsOf('schnorr-zkp', 'SchnorrZKP')) {
    it(`${fmt}: ${file}`, () => {
      const text = read(file);
      expect(text, 'REPLAYABLE').toMatch(/REPLAYABLE/);
      expect(text, 'nonce reuse').toMatch(/nonce reuse/i);
    });
  }
});

describe('F-0931: ShiftOps ports carry the TS non-minimal-result warning', () => {
  for (const [fmt, file] of portsOf('shift-ops', 'ShiftOps')) {
    it(`${fmt}: ${file}`, () => {
      const text = flat(read(file));
      expect(text).toMatch(/non-minimal/i);
      // The warning's examples are the ones executed below. `4 >> 2` was
      // wrongly claimed to leave 0x00; it leaves the minimal 0x01.
      expect(text).not.toMatch(/4 >> 2 leaves/);
      expect(text).toMatch(/16 << 3 leaves the 1-byte 0x80 and 1 >> 1 leaves 0x00/);
    });
  }
});

/**
 * Executes the warning's examples through the tri-modal oracle (the real
 * @bsv/sdk Spend engine, which enforces minimal numbers on a numeric read).
 */
describe('F-0931: the ShiftOps warning examples, executed', () => {
  const SRC = (expr: string) => `import { SmartContract, assert } from 'runar-lang';
export class S extends SmartContract {
  readonly n: bigint;
  constructor(n: bigint) { super(n); this.n = n; }
  public f() { assert(${expr}); }
}
`;
  const cases: Array<[string, bigint, boolean]> = [
    ['(this.n << 3n) === 0n', 16n, false], // 16 << 3 leaves 0x80: aborts
    ['(this.n >> 1n) === 0n', 1n, false], // 1 >> 1 leaves 0x00: aborts
    ['(this.n >> 2n) === 1n', 4n, true], //  4 >> 2 leaves 0x01: minimal, accepted
    ['(this.n << 3n) === 96n', 12n, true], // the file's own a = 12 example
    ['(this.n >> 2n) === 3n', 12n, true],
  ];
  for (const [expr, n, accepted] of cases) {
    for (const off of [false, true]) {
      it(`${expr} with n = ${n} is ${accepted ? 'accepted' : 'refused'} (constant folding ${off ? 'off' : 'on'})`, () => {
        const r = runTriModalExecution({
          source: SRC(expr), fileName: 'S.runar.ts', method: 'f', args: [],
          constructorArgs: { n }, disableConstantFolding: off,
        });
        expect(r.spendAccepted).toBe(accepted);
      });
    }
  }
});

describe('F-0931: Ruby P2Blake3PKH spec does not call blake3_hash a mock', () => {
  it('examples/ruby/p2blake3pkh/p2blake3pkh_spec.rb', () => {
    const text = read('examples/ruby/p2blake3pkh/p2blake3pkh_spec.rb');
    expect(text).not.toMatch(/blake3_hash is mocked/);
    expect(text).not.toMatch(/'00' \* 32 in test mode/);
  });
});
