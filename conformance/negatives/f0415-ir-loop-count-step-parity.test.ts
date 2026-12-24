import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { REPO, buildIrTiers, judge, compileHex, type Tier } from './tier-harness.js';

/**
 * F-0415 (CL-BUG-096) -- an `--ir` `loop` must carry a `count`, and a present
 * `step` must be 1 or -1. One rule, all seven tiers.
 *
 * Measured at 4411dbb1f on `bounded-loop`'s own golden IR (`verify`'s one
 * loop: count 5, start 0, step 1) with ONE loop field edited:
 *
 *   count removed   go, ruby ACCEPT `00009c77`: zero laps, the body and its
 *                   asserts silently dropped. python crashes in stack
 *                   lowering. rust, java, zig, ts refuse.
 *   step 0          go and zig compile the step-1 script (both default a
 *                   zero/any step to 1 or +-1); rust, python, ruby, java, ts
 *                   compile a constant-0 iterator. Every tier accepts, with
 *                   two different scripts.
 *   step 2 / -2     zig coerces to +-1; the other six honour the step. All
 *                   accept, two scripts.
 *   step "1"        python and ts coerce the string; the rest refuse.
 *
 * No frontend can produce any of these: every surface accepts only a unit
 * step (`extractLoopShape` returns `step: 1 | -1`; the Python surface says
 * "range() step must be 1 or -1"), and every frontend writes `count`. So the
 * rule is a refusal on the `--ir` boundary only: count present and numeric
 * (its range was already checked), step absent, null, 1 or -1.
 *
 * The reviewer's third claim -- Zig panics on `start + n*step` overflow -- was
 * STALE: F-0024 already sums the iterator in i128 (`f0024_loop_iter_overflow`).
 * The existing null-step split (go/python/ruby/zig read null as absent; rust,
 * java and ts refuse) is pre-existing and not changed here.
 *
 * WHAT THIS PROVES: with folding off and on, every tier refuses a missing
 * count and a step of 0, 2, -2 or "1", with a diagnostic naming the field;
 * and the unit-step controls (1, -1, absent in the six tiers that read it)
 * still compile to one hex.
 *
 * WHAT IT DOES NOT PROVE: the source path (unchanged), or nested loops beyond
 * the one in `bounded-loop`. Locally the Zig rows stay red until `runar-zig`
 * is rebuilt from source on Zig 0.16 (CI does).
 */

const foldOn = (t: Tier): Tier => ({
  ...t,
  argsFor: (p) => t.argsFor(p).filter((a) => a !== '--disable-constant-folding'),
});
const IR_TIERS = buildIrTiers();

const GOLDEN = join(REPO, 'conformance/tests/bounded-loop/expected-ir.json');

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0415-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

type Loop = Record<string, unknown>;

/** The golden with its single loop node passed through `edit`. */
function edited(edit: (loop: Loop) => void): string {
  const doc = JSON.parse(readFileSync(GOLDEN, 'utf-8')) as {
    methods: Array<{ body: Array<{ value: Loop }> }>;
  };
  let found = 0;
  for (const m of doc.methods) {
    for (const b of m.body) {
      if (b.value.kind === 'loop') {
        edit(b.value);
        found++;
      }
    }
  }
  expect(found, 'bounded-loop carries exactly one loop').toBe(1);
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, 'probe.ir.json');
  writeFileSync(path, JSON.stringify(doc));
  return path;
}

const REFUSED: Array<{ name: string; field: RegExp; edit: (l: Loop) => void }> = [
  { name: 'count removed', field: /count/i, edit: (l) => delete l.count },
  { name: 'step 0', field: /step/i, edit: (l) => (l.step = 0) },
  { name: 'step 2', field: /step/i, edit: (l) => (l.step = 2) },
  { name: 'step -2', field: /step/i, edit: (l) => (l.step = -2) },
  { name: 'step "1" (a string)', field: /step|unexpectedvaluetype|invalid type|cannot unmarshal/i, edit: (l) => (l.step = '1') },
];

describe('F-0415: an --ir loop needs a count and a unit step in every tier', () => {
  it('has all seven IR tiers', () => {
    expect(IR_TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of REFUSED) {
    it(`refused: ${c.name}`, () => {
      const path = edited(c.edit);
      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const on of [false, true]) {
        for (const tier of IR_TIERS) {
          const key = `${tier.id}/fold-${on ? 'on' : 'off'}`;
          const r = judge(on ? foldOn(tier) : tier, path);
          got[key] =
            r.verdict === 'rejected'
              ? c.field.test(r.diag) || /MissingField|InvalidLoopStep/.test(r.diag)
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-260)}`
              : `ACCEPTED: ${r.diag.slice(0, 60)}`;
          expected[key] = 'rejected';
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  // Controls: the unit steps still compile, and agree. `step: 1` is the
  // golden itself. An absent step is left out of the all-tier control
  // because TS refuses it (pre-existing, "Cannot convert undefined to a
  // BigInt"); the other six must agree with the golden's hex on it.
  it('accepted with one hex: step 1 and step -1', () => {
    for (const step of [1, -1]) {
      const path = edited((l) => (l.step = step));
      const got: Record<string, string> = {};
      for (const tier of IR_TIERS) got[tier.id] = compileHex(tier, path);
      expect(new Set(Object.values(got)).size, JSON.stringify(got)).toBe(1);
    }
  }, 900_000);

  it('an absent step still means 1 in the tiers that read it', () => {
    const golden = edited(() => {});
    const absent = edited((l) => delete l.step);
    const got: Record<string, string> = {};
    for (const tier of IR_TIERS.filter((t) => t.id !== 'ts')) {
      got[tier.id] = compileHex(tier, absent) === compileHex(tier, golden) ? 'same' : 'differs';
    }
    expect(Object.values(got).every((v) => v === 'same'), JSON.stringify(got)).toBe(true);
  }, 900_000);
});
