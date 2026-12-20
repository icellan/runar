import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TestContract, runDifferentialExecution } from 'runar-testing';

/**
 * R-094 / R-106 — the runtime-index READ of a FixedArray, at the examples layer.
 *
 * The conformance fixture pins the bytes across seven tiers and the witness
 * executes five spends; this is the third, independent reading: the ANF
 * interpreter running the SOURCE. The dispatch chain the expand pass builds is
 * a comparison per slot, so the cases that matter are the ends of the chain and
 * an index that falls off it.
 */
const __dirname = dirname(fileURLToPath(import.meta.url));
const FILE = 'ArrayIndex.runar.ts';
const source = readFileSync(join(__dirname, FILE), 'utf8');

describe('ArrayIndex (dynamic-index read)', () => {
  it.each([
    [0n, 10n],
    [1n, 20n],
    [2n, 30n],
    [3n, 40n],
  ])('table[%s] is %s', (i, expected) => {
    const c = TestContract.fromSource(source, {}, FILE);
    const r = c.call('lookup', { i, expected });
    expect(r.success, r.error).toBe(true);
  });

  it('a wrong expectation fails', () => {
    const c = TestContract.fromSource(source, {}, FILE);
    expect(c.call('lookup', { i: 1n, expected: 30n }).success).toBe(false);
  });

  it('an index past the end does not fall through to a neighbour', () => {
    const c = TestContract.fromSource(source, {}, FILE);
    expect(
      c.call('lookup', { i: 4n, expected: 10n }).success,
      'the dispatch chain must terminate in a failure, not wrap to slot 0',
    ).toBe(false);
  });

  it('the interpreter and the ScriptVM agree', () => {
    const r = runDifferentialExecution({
      source,
      fileName: FILE,
      method: 'lookup',
      args: [2n, 30n],
    });
    expect(r.agrees, `interpreter=${r.interpreterAccepted} vm=${r.vmAccepted}`).toBe(true);
    // F-0850: agreement alone is satisfied by BOTH engines rejecting. Pin the
    // expected verdict of each.
    expect(r.interpreterAccepted, 'the interpreter must accept table[2] === 30').toBe(true);
    expect(r.vmAccepted, 'the compiled script must accept table[2] === 30 on ScriptVM').toBe(true);
  });

  // F-0850: the runtime boundary matrix, each engine pinned INDEPENDENTLY.
  // Accepts: the first and last slot. Rejects: an in-range mismatch, and an
  // out-of-range index (past the end, negative) checked against EVERY slot
  // value, so a fallback to any slot other than the documented one is caught.
  //
  // The documented v1 behaviour (docs/language-reference.md, "Bounds-check
  // runtime indices yourself") is that a runtime-indexed read in expression
  // position does NOT bounds-check: an out-of-range index CLAMPS to the LAST
  // slot. Both engines do exactly that, so an out-of-range index against the
  // last slot's value (40) is ACCEPTED today. That row is pinned as such, on
  // purpose, and must flip to a rejection when the bounds check lands.
  const SLOTS = [10n, 20n, 30n, 40n];
  const LAST = SLOTS[SLOTS.length - 1]!;
  const rows: Array<[string, bigint, bigint, boolean]> = [
    ['first slot', 0n, 10n, true],
    ['last slot', 3n, 40n, true],
    ['in-range mismatch', 1n, 30n, false],
    ...SLOTS.map((v): [string, bigint, bigint, boolean] => [
      `index 4 vs slot value ${v}${v === LAST ? ' (documented clamp to the last slot)' : ''}`,
      4n,
      v,
      v === LAST,
    ]),
    ...SLOTS.map((v): [string, bigint, bigint, boolean] => [
      `index -1 vs slot value ${v}${v === LAST ? ' (documented clamp to the last slot)' : ''}`,
      -1n,
      v,
      v === LAST,
    ]),
  ];
  it.each(rows)(
    'differential: %s (i=%s, expected=%s) accepted=%s by BOTH the interpreter and the ScriptVM',
    (_name, i, expected, accepted) => {
      const r = runDifferentialExecution({ source, fileName: FILE, method: 'lookup', args: [i, expected] });
      expect(r.interpreterAccepted, `interpreter (vm=${r.vmAccepted})`).toBe(accepted);
      expect(r.vmAccepted, `vm (interpreter=${r.interpreterAccepted})`).toBe(accepted);
    },
  );

  it.each(SLOTS.slice(0, -1))('an index past the end does not fall through to the slot holding %s', (v) => {
    const c = TestContract.fromSource(source, {}, FILE);
    expect(c.call('lookup', { i: 4n, expected: v }).success).toBe(false);
  });
});
