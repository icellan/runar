import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { buildIrTiers, buildSourceTiers, compileHex, judge, type Tier } from '../../negatives/tier-harness.js';
import { isCiEnv } from '../../env.js';

// ---------------------------------------------------------------------------
// F-0159 (CL-BUG-002): a user-level bn254Pairing call is refused by every tier
// ---------------------------------------------------------------------------
//
// bn254Pairing is typed as returning one bigint, but the Go tier's
// EmitBN254Pairing leaves the 12 Fp limbs of an Fp12 value on the stack while
// stack lowering pushed ONE binding name for them, so every later stack depth
// was off by 11. Measured at a7ef30163: runar-go compiled the contract below
// (source AND --ir) to a 1,883,820-byte script ending
// `OP_FROMALTSTACK OP_DROP OP_ROT OP_NUMEQUALVERIFY OP_7 OP_NUMEQUAL`, which
// compares pairing limbs with each other instead of reading e and tag, so an
// honest spend aborts and the funds lock. The other six tiers already refused
// the builtin (TS/Rust/Python at typecheck as a Go-tier-only family; Ruby,
// Zig, Java at validation or codegen).
//
// What this file checks, with every available tier's real CLI:
//   - source: the contract is refused by all seven tiers; Go's diagnostic is
//     the F-0159 refusal (names bn254Pairing and the 12-limb result).
//   - --ir: the same ANF program (the one runar-go --emit-ir produced at
//     a7ef30163, sourceLoc stripped) is refused by all seven tiers; Go's
//     diagnostic is the F-0159 refusal. So is every variant in SPELLINGS x
//     shapes(): the call spelled `call`, `method_call` on `this`, and
//     `method_call` on another object (the Go tier's lowerMethodCall falls
//     through to the builtin for both), at top level, in an if arm, in a
//     loop body, in a private helper, and with its result unused.
//   - a private method literally named bn254Pairing still resolves through
//     method_call and compiles to the same 5 bytes in every tier.
//   - every refusal names bn254Pairing (except zig --ir, whose diagnostic is a
//     bare InvalidBuiltin), and a control IR with the call replaced by an
//     addition is accepted by every tier, so no refusal is vacuous.
// Red at a7ef30163 for go only (every source and --ir case accepted); the
// method_call cases were also red against the first F-0159 fix, which only
// matched `call`.
//
// What it does NOT prove: execution (nothing compiles, so there is no script
// to run); the bn254MultiPairing3 precomputed-limb issue (F-0160); that the
// other tiers' diagnostics are accurate for this builtin (TS/Rust/Python
// still tell the author to "compile this contract with the Go compiler",
// which Go now refuses too -- reported, not changed here).

const SOURCE = `import { SmartContract, assert, bn254Pairing } from 'runar-lang';
import type { Point } from 'runar-lang';

class PairArity extends SmartContract {
  constructor() {
    super();
  }

  public check(p: Point, q0: bigint, q1: bigint, q2: bigint, q3: bigint, e: bigint, tag: bigint) {
    const x = bn254Pairing(p, q0, q1, q2, q3);
    assert(x == e);
    assert(tag == 7n);
  }
}
`;

const PARAMS = [
  { name: 'p', type: 'Point' },
  ...['q0', 'q1', 'q2', 'q3', 'e', 'tag'].map((name) => ({ name, type: 'bigint' })),
];

type Binding = { name: string; value: Record<string, unknown> };
type Method = { name: string; isPublic: boolean; params: { name: string; type: string }[]; body: Binding[] };

const LOADS: Binding[] = [
  { name: 't0', value: { kind: 'load_param', name: 'p' } },
  { name: 't1', value: { kind: 'load_param', name: 'q0' } },
  { name: 't2', value: { kind: 'load_param', name: 'q1' } },
  { name: 't3', value: { kind: 'load_param', name: 'q2' } },
  { name: 't4', value: { kind: 'load_param', name: 'q3' } },
];
const TAG_ASSERT: Binding[] = [
  { name: 't9', value: { kind: 'load_param', name: 'tag' } },
  { name: 't10', value: { kind: 'load_const', value: 7 } },
  { name: 't11', value: { kind: 'bin_op', op: '===', left: 't9', right: 't10' } },
  { name: 't12', value: { kind: 'assert', value: 't11' } },
];
const ARGS5 = ['t0', 't1', 't2', 't3', 't4'];

function program(methods: Method[]): unknown {
  return {
    contractName: 'PairArity',
    parentClass: 'SmartContract',
    properties: [],
    methods: [
      { name: 'constructor', isPublic: false, params: [], body: [{ name: 't0', value: { kind: 'call', func: 'super', args: [] } }] },
      ...methods,
    ],
  };
}

// The ANF spellings that reach the Go tier's 12-limb arm: `call`, and
// `method_call` (lowerMethodCall falls through to the builtin unless a PRIVATE
// method of that name exists, whatever the object names).
const SPELLINGS: [string, Record<string, unknown>][] = [
  ['call', { kind: 'call', func: 'bn254Pairing', args: ARGS5 }],
  ['method_call this', { kind: 'method_call', object: 'this', method: 'bn254Pairing', args: ARGS5 }],
  ['method_call other object', { kind: 'method_call', object: 'c', method: 'bn254Pairing', args: ARGS5 }],
];

/** One spelling of the call (binding t5) in each position. */
function shapes(call: Record<string, unknown>): [string, unknown][] {
  const t5: Binding = { name: 't5', value: call };
  const check = (body: Binding[]): Method => ({ name: 'check', isPublic: true, params: PARAMS, body });
  return [
    // With the `call` spelling this is the ANF runar-go --emit-ir produced at
    // a7ef30163 (sourceLoc stripped); runar-go --ir compiled it to 1,883,820 bytes.
    ['top-level', program([check([
      ...LOADS, t5,
      { name: 'x', value: { kind: 'load_const', value: '@ref:t5' } },
      { name: 't6', value: { kind: 'load_param', name: 'e' } },
      { name: 't7', value: { kind: 'bin_op', op: '===', left: 'x', right: 't6' } },
      { name: 't8', value: { kind: 'assert', value: 't7' } },
      ...TAG_ASSERT,
    ])])],
    ['if-arm', program([check([
      ...LOADS,
      { name: 't9', value: { kind: 'load_param', name: 'tag' } },
      { name: 't10', value: { kind: 'load_const', value: 7 } },
      { name: 'c', value: { kind: 'bin_op', op: '===', left: 't9', right: 't10' } },
      { name: 'r', value: { kind: 'if', cond: 'c',
        then: [t5,
          { name: 't6', value: { kind: 'load_param', name: 'e' } },
          { name: 't7', value: { kind: 'bin_op', op: '===', left: 't5', right: 't6' } }],
        else: [{ name: 'f', value: { kind: 'load_const', value: false } }] } },
      { name: 't12', value: { kind: 'assert', value: 'r' } },
    ])])],
    ['loop-body', program([check([
      ...LOADS,
      { name: 'l', value: { kind: 'loop', count: 1, start: 0, step: 1, iterVar: 'i', body: [t5] } },
      ...TAG_ASSERT,
    ])])],
    ['private-helper', program([
      { name: 'pair', isPublic: false, params: PARAMS, body: [...LOADS, t5] },
      check([
        ...LOADS,
        { name: 'e0', value: { kind: 'load_param', name: 'e' } },
        { name: 'g0', value: { kind: 'load_param', name: 'tag' } },
        { name: 'x', value: { kind: 'method_call', object: 'this', method: 'pair', args: [...ARGS5, 'e0', 'g0'] } },
        { name: 't7', value: { kind: 'bin_op', op: '===', left: 'x', right: 'e0' } },
        { name: 't8', value: { kind: 'assert', value: 't7' } },
      ]),
    ])],
    ['dead', program([check([...LOADS, t5, ...TAG_ASSERT])])],
  ];
}

const DIR = mkdtempSync(join(tmpdir(), 'f0159-bn254-pairing-'));
const SRC_PATH = join(DIR, 'PairArity.runar.ts');
writeFileSync(SRC_PATH, SOURCE);

let seq = 0;
function writeIr(ir: unknown): string {
  const path = join(DIR, `ir${seq++}.anf.json`);
  writeFileSync(path, JSON.stringify(ir, null, 2));
  return path;
}

const IR_CASES: [string, string][] = SPELLINGS.flatMap(([sp, call]) =>
  shapes(call).map(([shape, ir]) => [`${sp} ${shape}`, writeIr(ir)] as [string, string]),
);

// Control 1: every shape with the pairing call replaced by `q0 + q1`. Every
// tier must ACCEPT each, so a refusal above is caused by the call and not by
// the shape of the hand-written IR (zig's --ir refusal is a bare
// "error: InvalidBuiltin" that does not name the builtin).
const CONTROL_CASES: [string, string][] = shapes({ kind: 'bin_op', op: '+', left: 't1', right: 't2' }).map(
  ([shape, ir]) => [shape, writeIr(ir)] as [string, string],
);

// Control 2: a PRIVATE method literally named bn254Pairing. A method_call to
// it resolves to the private method (inlined), never to the builtin, so every
// tier must ACCEPT it; every tier emits `7b7b937c9c`.
const SHADOW_IR_PATH = writeIr({
  contractName: 'PairArity',
  parentClass: 'SmartContract',
  properties: [],
  methods: [
    { name: 'constructor', isPublic: false, params: [], body: [{ name: 't0', value: { kind: 'call', func: 'super', args: [] } }] },
    { name: 'bn254Pairing', isPublic: false, params: [{ name: 'a', type: 'bigint' }, { name: 'b', type: 'bigint' }], body: [
      { name: 's0', value: { kind: 'load_param', name: 'a' } },
      { name: 's1', value: { kind: 'load_param', name: 'b' } },
      { name: 's2', value: { kind: 'bin_op', op: '+', left: 's0', right: 's1' } },
    ] },
    { name: 'check', isPublic: true, params: [{ name: 'a', type: 'bigint' }, { name: 'b', type: 'bigint' }, { name: 'e', type: 'bigint' }], body: [
      { name: 't0', value: { kind: 'load_param', name: 'a' } },
      { name: 't1', value: { kind: 'load_param', name: 'b' } },
      { name: 't5', value: { kind: 'method_call', object: 'this', method: 'bn254Pairing', args: ['t0', 't1'] } },
      { name: 't6', value: { kind: 'load_param', name: 'e' } },
      { name: 't7', value: { kind: 'bin_op', op: '===', left: 't5', right: 't6' } },
      { name: 't8', value: { kind: 'assert', value: 't7' } },
    ] },
  ],
});

const SPAWN_TIMEOUT = 240_000;
const GO_REFUSAL = 'bn254Pairing() is refused: it leaves the 12 Fp limbs of an Fp12 pairing value';

function checkTiers(label: string, tiers: Tier[], input: string): void {
  const available = tiers.filter((t) => t.cmd !== null);

  it(`${label}: every tier is built (strict in CI, go locally)`, () => {
    const missing = tiers.filter((t) => t.cmd === null).map((t) => t.id);
    if (isCiEnv(process.env)) expect(missing).toEqual([]);
    expect(available.map((t) => t.id)).toContain('go');
  });

  for (const tier of available) {
    it(`${label}: ${tier.id} refuses a user-level bn254Pairing call`, () => {
      const { verdict, diag } = judge(tier, input);
      expect(verdict, `${tier.id} compiled bn254Pairing (${label})`).toBe('rejected');
      // Every tier must refuse BECAUSE of bn254Pairing, not some unrelated
      // shape error that would make this check vacuous.
      // zig --ir prints only "error: InvalidBuiltin"; the control below pins
      // that refusal to the call.
      if (!(label.startsWith('--ir') && tier.id === 'zig')) {
        expect(diag, `${tier.id} refused for another reason`).toMatch(/bn254Pairing/);
      }
      if (tier.id === 'go') expect(diag).toContain(GO_REFUSAL);
    }, SPAWN_TIMEOUT);
  }
}

describe('F-0159: bn254Pairing (12-limb result, no Rúnar type) is refused by every tier', () => {
  checkTiers('source', buildSourceTiers(), SRC_PATH);
  for (const [name, path] of IR_CASES) checkTiers(`--ir ${name}`, buildIrTiers(), path);

  for (const tier of buildIrTiers().filter((t) => t.cmd !== null)) {
    for (const [shape, path] of CONTROL_CASES) {
      it(`--ir control: ${tier.id} compiles the ${shape} IR without the pairing call`, () => {
        const { verdict, diag } = judge(tier, path);
        expect(verdict, `${tier.id} refused the ${shape} control IR: ${diag.slice(0, 300)}`).toBe('accepted');
      }, SPAWN_TIMEOUT);
    }
    it(`--ir control: ${tier.id} resolves a method_call to a private method named bn254Pairing`, () => {
      expect(compileHex(tier, SHADOW_IR_PATH)).toBe('7b7b937c9c');
    }, SPAWN_TIMEOUT);
  }
});
