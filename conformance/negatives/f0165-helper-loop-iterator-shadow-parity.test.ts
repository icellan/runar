import { describe, it, expect, beforeAll } from 'vitest';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { LockingScript, UnlockingScript } from '@bsv/sdk';
import {
  CONSENSUS_SPEND_CONTEXT,
  newConsensusSpend,
} from '../../packages/runar-testing/src/consensus-spend.js';
import { buildIrTiers, buildSourceTiers, compileHex } from './tier-harness.js';

/**
 * F-0165 (CL-BUG-034) — a private helper's for-loop whose iteration variable
 * has the same name as a live local of the caller.
 *
 * Stack lowering unrolls a loop and, after each lap, removed "the iteration
 * variable" by NAME if any slot of that name was still on the stack. A helper
 * is inlined into its caller's stack, so when the helper's body had already
 * consumed its own iterator, that name lookup found the CALLER's same-named
 * slot and dropped it. Every tier emitted the same bytes:
 *
 *   - IterDead (below): the caller's live `i = a + 1` was dropped and a dead
 *     residue answered `assert(i == ex)`. The script accepted (a=1, b=0,
 *     ex=1), which the source rejects, and rejected (1, 0, 2), which the
 *     source accepts.
 *   - IterLoop: the caller's own loop variable was dropped, and the caller's
 *     later read of it was refused ("method parameter 'i' is not on the stack
 *     at a post-consumption reference"), a refusal of legal source.
 *
 * The fix: for a loop lowered inside an INLINED PRIVATE HELPER (the
 * `inInlinedHelper` flag every tier already keeps for F-0130), count the slots
 * carrying the iterator's name before it is pushed, and clean up only when the
 * body left MORE than that. With no name collision the count before the push
 * is 0, so the condition is exactly the old one and honest bytes cannot move.
 * A loop outside a helper keeps the old name test: the frontend alpha-renames
 * a same-method collision (N-046), so only hand-built `--ir` reaches one, and
 * the F-0092 pinned bytes for that shape stay as they were (SAME_METHOD below).
 *
 * A second mechanism (review of F-0165, S18): `helperOuterReads` counted a
 * helper loop's read of its own iterator (`load_param <iterVar>`) as a read
 * of a CALLER slot of that name, so the caller protected its `i` across the
 * call and a helper local `i` was left above it to answer the caller's later
 * read. Such a read is now skipped when the name is the iterVar of an
 * enclosing loop in the same helper. S18 (fail-open before), S16, S09 and S31
 * (correct before, bytes differed from the renamed form) pin it.
 *
 * What this proves, per tier (fold-ON CLI default): each colliding contract
 * compiles to the same bytes as its copy with the helper's iterator renamed,
 * those bytes equal the pinned hex measured on the renamed form, and they
 * execute exactly as the source on `@bsv/sdk` Spend under consensus rules for
 * every argument triple in the grid. The pre-fix IterDead script is pinned
 * and executed, so the test shows the old bytes accepted what the source
 * rejects. IterUnused (the helper never reads its iterator, so the cleanup
 * removes the iterator's own slot) is a control that already matched before
 * the fix and must not move.
 *
 * SAME_METHOD: every tier's `--ir` path compiles the hand-built F-0092
 * program (outer `i = 99` and a loop with iterVar `i` in the SAME public
 * method) to the bytes pinned by f0092-loop-itervar-fold.test.ts, which
 * execute as that test documents (start=-2 accepted, start=-99 rejected).
 *
 * What it does NOT prove: fold-OFF output of the source cases; formats other
 * than `.runar.ts` (the change is in stack lowering, after every parser has
 * produced the same ANF); a same-method `--ir` collision whose outer slot is
 * LIVE after the loop (still dropped by name: open); other name-based slot
 * lookups (a helper PARAMETER named like a caller local, method_call objects
 * naming a live binding — F-0164 FU-2 — or branch-residue draining), which are
 * separate items.
 */

const contract = (name: string, helper: string, method: string) =>
  `import { SmartContract, assert } from 'runar-lang';

class ${name} extends SmartContract {
  constructor() { super(); }

${helper}

${method}
}
`;

const DEAD_HELPER = (v: string) => `  private h(n: bigint): boolean {
    let s = 0n;
    for (let ${v} = 0n; ${v} < 1n; ${v}++) { s = s + ${v}; }
    return s == n;
  }`;
const DEAD_METHOD = `  public m(a: bigint, b: bigint, ex: bigint) {
    let i = a;
    i = i + 1n;
    assert(this.h(b));
    assert(i == ex);
  }`;

const LOOP_HELPER = (v: string) => `  private h(n: bigint): boolean {
    let s = 0n;
    for (let ${v} = 0n; ${v} < 2n; ${v}++) { s = s + ${v}; }
    return s == n;
  }`;
const LOOP_METHOD = `  public m(x: bigint, ex: bigint) {
    let acc = 0n;
    for (let i = 0n; i < 2n; i++) { assert(this.h(x)); acc = acc + i; }
    assert(acc == ex);
  }`;

const UNUSED_HELPER = (v: string) => `  private h(n: bigint): bigint {
    let s = n;
    for (let ${v} = 0n; ${v} < 2n; ${v}++) { s = s + 1n; }
    return s;
  }`;
const UNUSED_METHOD = `  public m(a: bigint, b: bigint, ex: bigint) {
    let i = a;
    i = i + 1n;
    assert(this.h(b) == 2n);
    assert(i == ex);
  }`;

/** S18: the loop is in a helper (`g`) called from a helper (`h`) that has a
 *  local `i`. Before the F-0165 `helperOuterReads` change, `g`'s read of its
 *  own iterator counted as a read of a caller slot `i`, so the caller kept
 *  its `i` protected across the call, `h`'s local `i` was left above it, and
 *  `m`'s `+ i` read `h`'s local: the script accepted (a=1, b=0, ex=2). */
const S18_HELPERS = (v: string) => `  private g(n: bigint): bigint { let s = n; for (let ${v} = 0n; ${v} < 1n; ${v}++) { s = s + ${v}; } return s; }
  private h(n: bigint): bigint { let i = n + 1n; let t = this.g(0n); return i + t; }`;
const S18_METHOD = `  public m(a: bigint, b: bigint, ex: bigint) {
    let i = a;
    i = i + 1n;
    assert(this.h(b) + i == ex);
  }`;

/** S16 (the caller's `i` is dead before the call): correct before, but the
 *  helper's iterator read kept the caller's `i` alive across the call. */
const S16_HELPER = (v: string) =>
  `  private h(n: bigint): boolean { let s = 0n; for (let ${v} = 0n; ${v} < 1n; ${v}++) { s = s + ${v}; } return s == n; }`;
const S16_METHOD = `  public m(a: bigint, b: bigint, ex: bigint) {
    let i = a;
    assert(i == ex);
    assert(this.h(b));
  }`;

/** S09: a helper loop over `i` that calls a helper with its own loop over `i`. */
const S09_HELPERS = (v: string) => `  private g(n: bigint): bigint { let t = 0n; for (let ${v} = 0n; ${v} < 2n; ${v}++) { t = t + ${v}; } return t + n; }
  private h(n: bigint): boolean { let s = 0n; for (let ${v} = 0n; ${v} < 2n; ${v}++) { s = s + this.g(${v}); } return s == n; }`;

/** S31: a helper loop called from a caller loop over `i`, inside an if arm. */
const S31_HELPER = (v: string) =>
  `  private h(n: bigint): bigint { let s = n; for (let ${v} = 0n; ${v} < 2n; ${v}++) { s = s + ${v}; } return s; }`;
const S31_METHOD = `  public m(x: bigint, ex: bigint) {
    let acc = 0n;
    for (let i = 0n; i < 2n; i++) { if (x > 0n) { acc = acc + this.h(i); } else { acc = acc + i; } }
    assert(acc == ex + x);
  }`;

interface Pair {
  name: string;
  shadowed: string;
  renamed: string;
  /** Hex of the renamed form, measured at 9778e4e05 (all seven tiers agreed).
   *  IterLoop, S18 and S31 are the shorter scripts since a private call leaves
   *  no extra slots. */
  hex: string;
  /** Source semantics over the public method's arguments, in push order. */
  ok: (args: bigint[]) => boolean;
  arity: number;
}

const PAIRS: Pair[] = [
  {
    name: 'IterDead',
    shadowed: contract('IterDead', DEAD_HELPER('i'), DEAD_METHOD),
    renamed: contract('IterDead', DEAD_HELPER('k'), DEAD_METHOD),
    hex: '7b51787c93537a007c9d7b9c77',
    ok: ([a, b, ex]) => b === 0n && a! + 1n === ex,
    arity: 3,
  },
  {
    name: 'IterLoop',
    shadowed: contract('IterLoop', LOOP_HELPER('i'), LOOP_METHOD),
    renamed: contract('IterLoop', LOOP_HELPER('k'), LOOP_METHOD),
    hex: '00005379008b7c9d9351537a008b7c9d937c9c',
    ok: ([x, ex]) => x === 1n && ex === 1n,
    arity: 2,
  },
  {
    name: 'IterUnused',
    shadowed: contract('IterUnused', UNUSED_HELPER('i'), UNUSED_METHOD),
    renamed: contract('IterUnused', UNUSED_HELPER('k'), UNUSED_METHOD),
    hex: '7b51787c93537a00517b7c937751517b7c9377529d7b9c77',
    ok: ([a, b, ex]) => b === 0n && a! + 1n === ex,
    arity: 3,
  },
  {
    name: 'S18',
    shadowed: contract('S18', S18_HELPERS('i'), S18_METHOD),
    renamed: contract('S18', S18_HELPERS('k'), S18_METHOD),
    hex: '7b51787c93537a8b00937c937b9c77',
    ok: ([a, b, ex]) => b! + 1n + (a! + 1n) === ex,
    arity: 3,
  },
  {
    name: 'S16',
    shadowed: contract('S16', S16_HELPER('i'), S16_METHOD),
    renamed: contract('S16', S16_HELPER('k'), S16_METHOD),
    hex: '7b7c9d007c9c',
    ok: ([a, b, ex]) => a === ex && b === 0n,
    arity: 3,
  },
  {
    name: 'S09',
    shadowed: contract('S09', S09_HELPERS('i'), DEAD_METHOD),
    renamed: contract('S09', S09_HELPERS('k'), DEAD_METHOD),
    hex: '7b51787c93537a0000008b7c939351008b7c93937c9d7b9c77',
    ok: ([a, b, ex]) => b === 3n && a! + 1n === ex,
    arity: 3,
  },
  {
    name: 'S31',
    shadowed: contract('S31', S31_HELPER('i'), S31_METHOD),
    renamed: contract('S31', S31_HELPER('k'), S31_METHOD),
    hex: '0000537900a0638b787c93767767787c937677687c7551537900a0638b787c93767767787c937677687c757c7b939c',
    ok: ([x, ex]) => (x! > 0n ? 3n : 1n) === ex! + x!,
    arity: 2,
  },
];

/** What every tier emitted for IterDead before the fix. */
const PRE_FIX_ITER_DEAD_HEX = '7b51787c93537a007b757c9d7c9c';

function pushNum(n: bigint): string {
  if (n === 0n) return '00';
  if (n <= 16n) return (0x50 + Number(n)).toString(16);
  throw new Error('pushNum only handles 0..16');
}

function accepts(lockingHex: string, args: bigint[]): boolean {
  try {
    return newConsensusSpend({
      ...CONSENSUS_SPEND_CONTEXT,
      lockingScript: LockingScript.fromHex(lockingHex),
      unlockingScript: UnlockingScript.fromHex(args.map(pushNum).join('')),
      otherInputs: [],
      outputs: [],
    }).validate();
  } catch {
    return false; // a thrown validation error is a failed spend
  }
}

function grid(arity: number): bigint[][] {
  let out: bigint[][] = [[]];
  for (let k = 0; k < arity; k++) {
    out = out.flatMap((p) => [0n, 1n, 2n, 3n].map((v) => [...p, v]));
  }
  return out;
}

/** The argument tuples on which the script and the source disagree. */
function disagreements(hex: string, pair: Pair): string[] {
  const out: string[] = [];
  for (const args of grid(pair.arity)) {
    const got = accepts(hex, args);
    if (got !== pair.ok(args)) out.push(`(${args.join(',')}) script ${got ? 'accepts' : 'rejects'}`);
  }
  return out;
}

/**
 * The hand-built F-0092 program, copied verbatim from
 * packages/runar-compiler/src/__tests__/f0092-loop-itervar-fold.test.ts, and
 * its pinned script. The `77` (OP_NIP) after the first lap removes the dead
 * outer `i`; that is the same-method behaviour this item leaves unchanged.
 */
const SAME_METHOD_IR = `{"contractName":"IterShadow","methods":[{"body":[{"name":"t0","value":{"kind":"load_prop","name":"expectedSum"}},{"name":"t1","value":{"args":["t0"],"func":"super","kind":"call"}},{"name":"t2","value":{"kind":"load_prop","name":"expectedSum"}},{"name":"t3","value":{"kind":"update_prop","name":"expectedSum","value":"t2"}}],"isPublic":false,"name":"constructor","params":[{"name":"expectedSum","type":"bigint"}]},{"body":[{"name":"one","value":{"kind":"load_const","value":1}},{"name":"i","value":{"kind":"load_const","value":99}},{"name":"t0","value":{"kind":"load_const","value":0}},{"name":"sum","value":{"kind":"load_const","value":"@ref:t0"}},{"name":"t5","value":{"body":[{"name":"t1","value":{"kind":"load_param","name":"start"}},{"name":"t2","value":{"kind":"bin_op","left":"sum","op":"+","right":"t1"}},{"name":"t3","value":{"kind":"bin_op","op":"*","left":"i","right":"one"}},{"name":"t4","value":{"kind":"bin_op","left":"t2","op":"+","right":"t3"}},{"name":"sum","value":{"kind":"load_const","value":"@ref:t4"}}],"count":5,"iterVar":"i","kind":"loop","start":0,"step":1}},{"name":"t6","value":{"kind":"load_prop","name":"expectedSum"}},{"name":"t7","value":{"kind":"bin_op","left":"sum","op":"===","right":"t6"}},{"name":"t8","value":{"kind":"assert","value":"t7"}}],"isPublic":true,"name":"verify","params":[{"name":"start","type":"bigint"}]}],"parentClass":"SmartContract","properties":[{"name":"expectedSum","readonly":true,"type":"bigint"}]}`;
const SAME_METHOD_HEX =
  '510163000054797b7c937c53799593775153797b7c937c527995935253797b7c937c527995935353797b7c937c5279959354537a7b7c937c7b9593009c';

/** Minimal script-number push of a small signed integer. */
function pushInt(n: bigint): string {
  if (n >= 0n && n <= 16n) return pushNum(n);
  const neg = n < 0n;
  let a = neg ? -n : n;
  const bytes: number[] = [];
  while (a > 0n) {
    bytes.push(Number(a & 0xffn));
    a >>= 8n;
  }
  if (bytes[bytes.length - 1]! & 0x80) bytes.push(0);
  if (neg) bytes[bytes.length - 1]! |= 0x80;
  return bytes.length.toString(16).padStart(2, '0') + bytes.map((b) => b.toString(16).padStart(2, '0')).join('');
}

function acceptsRaw(lockingHex: string, unlockingHex: string): boolean {
  try {
    return newConsensusSpend({
      ...CONSENSUS_SPEND_CONTEXT,
      lockingScript: LockingScript.fromHex(lockingHex),
      unlockingScript: UnlockingScript.fromHex(unlockingHex),
      otherInputs: [],
      outputs: [],
    }).validate();
  } catch {
    return false;
  }
}

const TIERS = buildSourceTiers();
const IR_TIERS = buildIrTiers();

let dir = '';
let seq = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0165-helper-loop-iter-'));
});
function put(name: string, text: string): string {
  const d = mkdtempSync(join(dir, `c${seq++}-`));
  const p = join(d, `${name}.runar.ts`);
  writeFileSync(p, text);
  return p;
}

describe('F-0165: a helper loop iterator named like a caller local — seven tiers, executed on @bsv/sdk', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  it('the IterDead script every tier emitted before the fix contradicts the source', () => {
    // Source: (1, 0, 1) is rejected (i = 2 != 1); (1, 0, 2) is accepted.
    expect(accepts(PRE_FIX_ITER_DEAD_HEX, [1n, 0n, 1n])).toBe(true);
    expect(accepts(PRE_FIX_ITER_DEAD_HEX, [1n, 0n, 2n])).toBe(false);
  });

  it('the pinned renamed-form scripts execute as the source (validates the harness)', () => {
    for (const pair of PAIRS) expect(disagreements(pair.hex, pair), pair.name).toEqual([]);
    expect(accepts(PAIRS[0]!.hex, [1n, 0n, 1n])).toBe(false);
    expect(accepts(PAIRS[0]!.hex, [1n, 0n, 2n])).toBe(true);
  });

  for (const tier of TIERS) {
    for (const pair of PAIRS) {
      it(`${tier.id}: ${pair.name} compiles to the bytes of its renamed form and executes as the source`, () => {
        const renamed = compileHex(tier, put(pair.name, pair.renamed));
        const shadowed = compileHex(tier, put(pair.name, pair.shadowed));
        expect(renamed).toBe(pair.hex);
        expect(shadowed).toBe(renamed);
        expect(disagreements(shadowed, pair)).toEqual([]);
      }, tier.timeoutMs * 2);
    }
  }

  it('has all seven --ir tiers', () => {
    expect(IR_TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  it('the pinned same-method (F-0092) script executes as documented', () => {
    expect(acceptsRaw(SAME_METHOD_HEX, pushInt(-2n))).toBe(true);
    expect(acceptsRaw(SAME_METHOD_HEX, pushInt(-99n))).toBe(false);
  });

  for (const tier of IR_TIERS) {
    it(`${tier.id}: a same-method loop iterator named like an outer binding (--ir, F-0092 shape) keeps its pinned bytes`, () => {
      const d = mkdtempSync(join(dir, `ir${seq++}-`));
      const p = join(d, 'IterShadow.ir.json');
      writeFileSync(p, SAME_METHOD_IR);
      expect(compileHex(tier, p)).toBe(SAME_METHOD_HEX);
    }, tier.timeoutMs);
  }
});
