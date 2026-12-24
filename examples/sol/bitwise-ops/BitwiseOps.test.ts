import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TestContract, runStatelessSigned } from 'runar-testing';

const __dirname = dirname(fileURLToPath(import.meta.url));
const source = readFileSync(join(__dirname, 'BitwiseOps.runar.sol'), 'utf8');
const FILE_NAME = 'BitwiseOps.runar.sol';

// The caller supplies the expected shift / AND / OR / XOR results and the
// contract checks them (F-167: it used to assert only tautologies, so no input
// could fail). The wrong-value cases below are what prove the asserts now
// constrain something; they run on the interpreter only — the on-chain
// accept/reject for the same values is pinned by
// conformance/witnesses/real-crypto/bitwise-ops.json on @bsv/sdk's Spend.
// a = 12, b = 10 are 1-byte operands whose results stay below 0x80, so the
// byte-array opcodes agree with integer arithmetic for every value used here.
describe('BitwiseOps (Solidity)', () => {
  it('compiles via TestContract.fromSource', () => {
    const c = TestContract.fromSource(source, { a: 42n, b: 17n }, FILE_NAME);
    expect(c.state.a).toBe(42n);
    expect(c.state.b).toBe(17n);
  });

  it('testShift accepts the correct results (12 << 2 = 48, 12 >> 1 = 6)', () => {
    const c = TestContract.fromSource(source, { a: 12n, b: 10n }, FILE_NAME);
    const r = c.call('testShift', { expectedLeft: 48n, expectedRight: 6n });
    expect(r.success).toBe(true);
  });

  it('testShift REJECTS a wrong left-shift result', () => {
    const c = TestContract.fromSource(source, { a: 12n, b: 10n }, FILE_NAME);
    const r = c.call('testShift', { expectedLeft: 49n, expectedRight: 6n });
    expect(r.success).toBe(false);
  });

  it('testShift REJECTS a wrong right-shift result', () => {
    const c = TestContract.fromSource(source, { a: 12n, b: 10n }, FILE_NAME);
    const r = c.call('testShift', { expectedLeft: 48n, expectedRight: 7n });
    expect(r.success).toBe(false);
  });

  it('testBitwise accepts the correct results (8, 14, 6)', () => {
    const c = TestContract.fromSource(source, { a: 12n, b: 10n }, FILE_NAME);
    const r = c.call('testBitwise', { expectedAnd: 8n, expectedOr: 14n, expectedXor: 6n });
    expect(r.success).toBe(true);
  });

  it('testBitwise REJECTS swapped AND / OR results', () => {
    const c = TestContract.fromSource(source, { a: 12n, b: 10n }, FILE_NAME);
    const r = c.call('testBitwise', { expectedAnd: 14n, expectedOr: 8n, expectedXor: 6n });
    expect(r.success).toBe(false);
  });

  it('testBitwise is UNSPENDABLE for these values (non-minimal AND result)', () => {
  // a=42, b=17 -> 42 & 17 = 0, and OP_AND PRESERVES the operands' 1-byte
  // length, so the result is the NON-MINIMAL [0x00]. The next line consumes it
  // with `===`, a numeric op, and every numeric op on chain decodes with
  // fRequireMinimal=true and ABORTS. So this spend is impossible, whatever
  // expected values the caller supplies.
  //
  // Verified against consensus (`Spend.validate()`), not just the interpreter:
  //   a=42,b=17 -> interp=false spend=false      a=0,b=0 -> both accept
  //   a=1,b=1   -> interp=false spend=false      a=3,b=1 -> both accept
  //
  // Until 2026-08-17 the interpreter re-minimised the result and this asserted
  // `.toBe(true)` — a green test for a spend no node would accept.
    const c = TestContract.fromSource(source, { a: 42n, b: 17n }, FILE_NAME);
    const r = c.call('testBitwise', { expectedAnd: 0n, expectedOr: 59n, expectedXor: 59n });
    expect(r.success).toBe(false);
  });

  it('testBitwise runs on zero', () => {
    const c = TestContract.fromSource(source, { a: 0n, b: 0n }, FILE_NAME);
    const r = c.call('testBitwise', { expectedAnd: 0n, expectedOr: 0n, expectedXor: 0n });
    expect(r.success).toBe(true);
  });
});

// F-1031: emitted-script verdicts. The interpreter tests above run on host integer
// arithmetic; OP_AND / OP_OR / OP_XOR actually keep the operands' byte length, so a
// zero-valued result is the NON-minimal [0x00] and the numeric `===` that consumes it
// aborts under fRequireMinimal. These rows compile the example and run the emitted
// locking script on @bsv/sdk's consensus `Spend` (runStatelessSigned: real engine,
// ANF interpreter cross-checked), with verdicts taken from the engine and from the
// worked-out reasoning in the comments rather than from the host model:
//   (42,17): 42 & 17 = 0 -> [0x00] non-minimal -> the spend is impossible whatever the
//            caller supplies, even the integer-correct tuple (0, 59, 59)  => REJECT
//   (1,1)  : 1 ^ 1 = 0 -> [0x00] non-minimal                                => REJECT
//   (0,0)  : every result is 0 but a = b = 0 is the empty element; accepted   => ACCEPT
//   (3,1)  : (1, 3, 2), all minimal one-byte results                          => ACCEPT
// Proves the emitted bytes' verdict for these four operand pairs only. It does not
// cover signed or mixed-width operands or shifts reaching a sign/width boundary.
describe('BitwiseOps emitted-script verdicts (F-1031)', () => {
  const rows: Array<[string, bigint, bigint, [bigint, bigint, bigint], boolean]> = [
    ['(42,17) integer-correct tuple is unspendable', 42n, 17n, [0n, 59n, 59n], false],
    ['(1,1) integer-correct tuple is unspendable', 1n, 1n, [1n, 1n, 0n], false],
    ['(0,0) control is accepted', 0n, 0n, [0n, 0n, 0n], true],
    ['(3,1) control is accepted', 3n, 1n, [1n, 3n, 2n], true],
  ];
  it.each(rows)('testBitwise %s', (_name, a, b, expected, accept) => {
    const r = runStatelessSigned({
      source,
      fileName: FILE_NAME,
      method: 'testBitwise',
      args: [...expected],
      constructorArgs: { a, b },
    });
    expect(r.reachedEngine).toBe(true);
    expect(r.vmAccepted).toBe(accept);
    // Attribute every rejection to the non-minimal operand, not to some unrelated failure.
    if (!accept) expect(r.vmError).toContain('non-minimally encoded script number');
  });
});
