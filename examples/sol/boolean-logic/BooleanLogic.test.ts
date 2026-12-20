import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TestContract, ScriptExecutionContract } from 'runar-testing';

const __dirname = dirname(fileURLToPath(import.meta.url));
const source = readFileSync(join(__dirname, 'BooleanLogic.runar.sol'), 'utf8');
const FILE_NAME = 'BooleanLogic.runar.sol';

describe('BooleanLogic (Solidity)', () => {
  it('compiles via TestContract.fromSource', () => {
    const c = TestContract.fromSource(source, { threshold: 10n }, FILE_NAME);
    expect(c.state.threshold).toBe(10n);
  });

  it('passes when both inputs are above threshold', () => {
    const c = TestContract.fromSource(source, { threshold: 10n }, FILE_NAME);
    expect(c.call('verify', { a: 20n, b: 30n, flag: true }).success).toBe(true);
  });

  it('passes when one input is above and flag is false', () => {
    const c = TestContract.fromSource(source, { threshold: 10n }, FILE_NAME);
    expect(c.call('verify', { a: 20n, b: 5n, flag: false }).success).toBe(true);
  });

  it('rejects when neither is above threshold', () => {
    const c = TestContract.fromSource(source, { threshold: 10n }, FILE_NAME);
    expect(c.call('verify', { a: 1n, b: 2n, flag: false }).success).toBe(false);
  });
});

// F-1034: the same eight-row truth table the Go example enumerates, executed on the
// EMITTED script (compiled bytes on @bsv/sdk's Spend through ScriptExecutionContract),
// not on the host model. verify asserts `(a>T && b>T) || ((a>T || b>T) && !flag)` with
// T = 10; each row picks a/b as 11 (above) or 9 (below) so every &&, ||, ! operand
// order is exercised, including the opposite-operand-order rows (a below, b above).
// Strictness: a = b = T (10) is NOT above, so both flag values are refused.
// Proves the compiled verdict for these inputs only. It does not test short-circuit
// evaluation (the right-hand operands have no observable effect in this contract).
describe('BooleanLogic emitted-script truth table (F-1034)', () => {
  const rows: Array<[boolean, boolean, boolean, boolean]> = [
    // [a above T, b above T, flag, accepted]
    [true, true, true, true], // both above: flag irrelevant
    [true, true, false, true],
    [true, false, true, false], // one above, flag set: refused
    [true, false, false, true], // one above, flag clear: allowed
    [false, true, true, false],
    [false, true, false, true],
    [false, false, true, false], // neither above: always refused
    [false, false, false, false],
  ];
  it.each(rows)('a>T=%s b>T=%s flag=%s accepted=%s', (aAbove, bAbove, flag, accept) => {
    const contract = ScriptExecutionContract.fromSource(source, { threshold: 10n }, FILE_NAME);
    const a = aAbove ? 11n : 9n;
    const b = bAbove ? 11n : 9n;
    expect(contract.execute('verify', [a, b, flag]).success).toBe(accept);
  });

  it.each([false, true])('a == b == threshold is refused with flag=%s', (flag) => {
    const contract = ScriptExecutionContract.fromSource(source, { threshold: 10n }, FILE_NAME);
    expect(contract.execute('verify', [10n, 10n, flag]).success).toBe(false);
  });
});
