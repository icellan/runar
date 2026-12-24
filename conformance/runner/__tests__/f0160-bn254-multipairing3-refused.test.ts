import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import { buildIrTiers, buildSourceTiers, compileHex, judge, type Tier } from '../../negatives/tier-harness.js';
import { isCiEnv } from '../../env.js';

// ---------------------------------------------------------------------------
// F-0160 (CL-BUG-003): a user-level bn254MultiPairing3 call is refused by every tier
// ---------------------------------------------------------------------------
//
// The Go tier's EmitBN254MultiPairing3WithPrecomputed multiplies the 3-pair
// Miller-loop product by the Fp12 value `pre` (arguments 15..26) before the
// final exponentiation and constrains it in no way. At 8439b3b45 runar-go
// compiled a contract taking all 27 arguments as method parameters (the audit
// probe ForgeMP3) to a 3,780,141-byte script, and a spender who sets
// pre = MillerLoop(pairs)^-1 makes it accept three pairs whose pairing product
// is not one (executed by the audit on three consensus engines). Three
// revisions of a name-based "pre must be fixed" rule were each bypassed with
// an executed forgery (testdata/f0160: B1-B3, C1-C5, D1-D3), so the Go tier now
// refuses the builtin outright, like bn254Pairing (F-0159). The other six
// tiers never provided it.
//
// What this file checks, with every available tier's real CLI:
//   - source: `pre` from method parameters AND from readonly properties (a
//     form that would be sound, refused outright until the compiler can
//     enforce deploy-time constants) are refused by all seven tiers; Go's
//     diagnostic is the F-0160 refusal;
//   - --ir: every ANF spelling that reaches the Go builtin (`call`,
//     `method_call` on `this` / another object) in every position (top
//     level, if arm, loop body, private helper, dead), with pre from
//     parameters, readonly properties or literals, and the reviewers' eleven
//     forgeries, are refused by all seven tiers; Go names the F-0160 refusal;
//   - control: a private method literally named bn254MultiPairing3 still
//     resolves through method_call and every tier compiles it to the same
//     bytes.
// Red at 8439b3b45 for go only.
//
// What it does NOT prove: execution (nothing compiles); that the other tiers'
// refusals are more than "this family is Go-only".

const PAIRS = ['p1', 'q1x0', 'q1x1', 'q1y0', 'q1y1', 'p2', 'q2x0', 'q2x1', 'q2y0', 'q2y1', 'p3', 'q3x0', 'q3x1', 'q3y0', 'q3y1'];
const PRE = Array.from({ length: 12 }, (_, i) => `pre${i}`);
const typeOf = (i: number) => (i % 5 === 0 ? 'Point' : 'bigint');

function tsSource(preFromParams: boolean): string {
  const params = PAIRS.map((n, i) => `${n}: ${typeOf(i)}`);
  if (preFromParams) params.push(...PRE.map((n) => `${n}: bigint`));
  const props = preFromParams ? '' : PRE.map((n) => `  readonly ${n}: bigint;`).join('\n');
  const ctor = preFromParams
    ? '  constructor() {\n    super();\n  }'
    : `  constructor(${PRE.map((n) => `${n}: bigint`).join(', ')}) {\n    super(${PRE.join(', ')});\n` +
      PRE.map((n) => `    this.${n} = ${n};`).join('\n') + '\n  }';
  const args = [...PAIRS, ...PRE.map((n) => (preFromParams ? n : `this.${n}`))];
  return `import { SmartContract, assert, bn254MultiPairing3 } from 'runar-lang';
import type { Point } from 'runar-lang';

class MP3 extends SmartContract {
${props}

${ctor}

  public check(${params.join(', ')}) {
    assert(bn254MultiPairing3(${args.join(', ')}));
  }
}
`;
}

type Binding = { name: string; value: Record<string, unknown> };
type Method = { name: string; isPublic: boolean; params: { name: string; type: string }[]; body: Binding[] };

const PARAMS = [...PAIRS.map((name, i) => ({ name, type: typeOf(i) })), ...PRE.map((name) => ({ name, type: 'bigint' }))];
const PAIR_LOADS: Binding[] = PAIRS.map((n, i) => ({ name: `t${i}`, value: { kind: 'load_param', name: n } }));
const ARGS = [...PAIRS.map((_, i) => `t${i}`), ...PRE.map((_, i) => `k${i}`)];

type PreLoad = (i: number) => Binding;
const fromParam: PreLoad = (i) => ({ name: `k${i}`, value: { kind: 'load_param', name: `pre${i}` } });
const fromProp: PreLoad = (i) => ({ name: `k${i}`, value: { kind: 'load_prop', name: `pre${i}` } });
const fromConst: PreLoad = (i) => ({ name: `k${i}`, value: { kind: 'load_const', value: i + 1 } });

function program(props: boolean, methods: Method[]): unknown {
  return {
    contractName: 'MP3',
    parentClass: 'SmartContract',
    properties: props ? PRE.map((name) => ({ name, type: 'bigint', readonly: true })) : [],
    methods: [
      { name: 'constructor', isPublic: false, params: [], body: [{ name: 't0', value: { kind: 'call', func: 'super', args: [] } }] },
      ...methods,
    ],
  };
}

const SPELLINGS: [string, Record<string, unknown>][] = [
  ['call', { kind: 'call', func: 'bn254MultiPairing3', args: ARGS }],
  ['method_call this', { kind: 'method_call', object: 'this', method: 'bn254MultiPairing3', args: ARGS }],
  ['method_call other object', { kind: 'method_call', object: 'c', method: 'bn254MultiPairing3', args: ARGS }],
];

const TRUE_ASSERT: Binding[] = [
  { name: 'g0', value: { kind: 'load_const', value: true } },
  { name: 'g1', value: { kind: 'assert', value: 'g0' } },
];

/** One spelling of the call (binding r) in each position. */
function shapes(call: Record<string, unknown>, load: PreLoad, props: boolean): [string, unknown][] {
  const r: Binding = { name: 'r', value: call };
  const loads = [...PAIR_LOADS, ...PRE.map((_, i) => load(i))];
  const check = (body: Binding[]): Method => ({ name: 'check', isPublic: true, params: PARAMS, body });
  return [
    ['top-level', program(props, [check([...loads, r, { name: 'a', value: { kind: 'assert', value: 'r' } }])])],
    ['if-arm', program(props, [check([
      { name: 'c0', value: { kind: 'load_param', name: 'q1x0' } },
      { name: 'c1', value: { kind: 'load_const', value: 7 } },
      { name: 'c', value: { kind: 'bin_op', op: '===', left: 'c0', right: 'c1' } },
      { name: 'x', value: { kind: 'if', cond: 'c', then: [...loads, r],
        else: [{ name: 'f', value: { kind: 'load_const', value: false } }] } },
      { name: 'a', value: { kind: 'assert', value: 'x' } },
    ])])],
    ['loop-body', program(props, [check([
      { name: 'l', value: { kind: 'loop', count: 1, start: 0, step: 1, iterVar: 'i', body: [...loads, r] } },
      ...TRUE_ASSERT,
    ])])],
    // With `pre` from properties the helper takes only the pairs: an --ir helper
    // parameter named like a property is refused earlier, by the loader (F-0409).
    ['private-helper', program(props, [
      { name: 'pair', isPublic: false, params: props ? PARAMS.slice(0, PAIRS.length) : PARAMS, body: [...loads, r] },
      check([
        ...PAIR_LOADS, ...(props ? [] : PRE.map((_, i) => fromParam(i))),
        { name: 'x', value: { kind: 'method_call', object: 'this', method: 'pair', args: props ? ARGS.slice(0, PAIRS.length) : ARGS } },
        { name: 'a', value: { kind: 'assert', value: 'x' } },
      ]),
    ])],
    ['dead', program(props, [check([...loads, r, ...TRUE_ASSERT])])],
  ];
}

const DIR = mkdtempSync(join(tmpdir(), 'f0160-mp3-'));
let seq = 0;
function write(name: string, text: string): string {
  const path = join(DIR, `${seq++}-${name}`);
  writeFileSync(path, text);
  return path;
}
const writeIr = (ir: unknown) => write('ir.anf.json', JSON.stringify(ir, null, 2));

const FORGE_SRC: [string, string][] = [
  ['pre from parameters', write('MP3.runar.ts', tsSource(true))],
  ['pre from readonly properties', write('MP3.runar.ts', tsSource(false))],
];
const PRE_SOURCES: [string, PreLoad, boolean][] = [
  ['pre from params', fromParam, false],
  ['pre from readonly props', fromProp, true],
  ['pre from literals', fromConst, false],
];
const FORGE_IR: [string, string][] = PRE_SOURCES.flatMap(([pre, load, props]) =>
  SPELLINGS.flatMap(([sp, call]) =>
    shapes(call, load, props).map(([shape, ir]) => [`${pre} ${sp} ${shape}`, writeIr(ir)] as [string, string]),
  ),
);

// Control: a PRIVATE method literally named bn254MultiPairing3. A method_call
// to it resolves to the private method (inlined), never to the builtin, so
// every tier must ACCEPT it (same program as the F-0159 shadow control).
const SHADOW_IR_PATH = writeIr({
  contractName: 'MP3',
  parentClass: 'SmartContract',
  properties: [],
  methods: [
    { name: 'constructor', isPublic: false, params: [], body: [{ name: 't0', value: { kind: 'call', func: 'super', args: [] } }] },
    { name: 'bn254MultiPairing3', isPublic: false, params: [{ name: 'a', type: 'bigint' }, { name: 'b', type: 'bigint' }], body: [
      { name: 's0', value: { kind: 'load_param', name: 'a' } },
      { name: 's1', value: { kind: 'load_param', name: 'b' } },
      { name: 's2', value: { kind: 'bin_op', op: '+', left: 's0', right: 's1' } },
    ] },
    { name: 'check', isPublic: true, params: [{ name: 'a', type: 'bigint' }, { name: 'b', type: 'bigint' }, { name: 'e', type: 'bigint' }], body: [
      { name: 't0', value: { kind: 'load_param', name: 'a' } },
      { name: 't1', value: { kind: 'load_param', name: 'b' } },
      { name: 't5', value: { kind: 'method_call', object: 'this', method: 'bn254MultiPairing3', args: ['t0', 't1'] } },
      { name: 't6', value: { kind: 'load_param', name: 'e' } },
      { name: 't7', value: { kind: 'bin_op', op: '===', left: 't5', right: 't6' } },
      { name: 't8', value: { kind: 'assert', value: 't7' } },
    ] },
  ],
});

// The reviewers' IR forgeries, verbatim (compilers/go/compiler/testdata/f0160/).
// Each passed one revision of the abandoned fixedness gate; B1-B3 and D1-D3
// executed the audit's forgery under go-sdk.
const __dirname = dirname(fileURLToPath(import.meta.url));
const PROBE_DIR = join(__dirname, '../../../compilers/go/compiler/testdata/f0160');
const REVIEW_PROBES = [
  'b1_noslot_assert_in_helper_all12.json',
  'b2_helper_param_leak_all12.json',
  'b3_helper_local_leak_all12.json',
  'c1_st_binding_then_update_prop.json',
  'c2_st_noslot_named_mutprop.json',
  'c3_st_cso_chain.json',
  'c4_st_csoh_chain.json',
  'c5_st_dup_props_z.json',
  'd1_chain33_param_leak.json',
  'd2_chain34_local_leak.json',
  'd3_rawscript_slots_UnsafeSmartContract.json',
];

// B1 reads the caller's k0..k11 from inside the helper. Since X-0004 (c23deb24d)
// a helper cannot see its caller's stack names, so these four tiers refuse at
// the first such read, before they reach the builtin. Go and Java refuse the
// builtin itself.
const B1 = 'b1_noslot_assert_in_helper_all12.json';
const B1_LEAK_REFUSED_BY = ['ts', 'rust', 'python', 'ruby'];
const B1_LEAK_REFUSAL = /value ['"]k0['"] not found on stack/i;

const SPAWN_TIMEOUT = 240_000;
const GO_REFUSAL = 'bn254MultiPairing3() is refused: its twelve pre arguments are an unconstrained Fp12';

function checkForge(label: string, tiers: Tier[], input: string): void {
  const available = tiers.filter((t) => t.cmd !== null);

  it(`${label}: every tier is built (strict in CI, go locally)`, () => {
    const missing = tiers.filter((t) => t.cmd === null).map((t) => t.id);
    if (isCiEnv(process.env)) expect(missing).toEqual([]);
    expect(available.map((t) => t.id)).toContain('go');
  });

  for (const tier of available) {
    it(`${label}: ${tier.id} refuses a user-level bn254MultiPairing3 call`, () => {
      const { verdict, diag } = judge(tier, input);
      expect(verdict, `${tier.id} compiled bn254MultiPairing3 (${label})`).toBe('rejected');
      // Every tier must refuse BECAUSE of bn254MultiPairing3 (or, for B1, of
      // the name leak it needs), not some unrelated shape error (zig --ir prints only "error: InvalidBuiltin";
      // the shadow control below shows the harness drives each tier).
      if (!(label.startsWith('--ir') && tier.id === 'zig')) {
        const reason = label.endsWith(B1) && B1_LEAK_REFUSED_BY.includes(tier.id) ? B1_LEAK_REFUSAL : /bn254MultiPairing3/;
        expect(diag, `${tier.id} refused for another reason`).toMatch(reason);
      }
      if (tier.id === 'go') expect(diag).toContain(GO_REFUSAL);
    }, SPAWN_TIMEOUT);
  }
}

describe('F-0160: bn254MultiPairing3 (unconstrained precomputed limbs) is refused by every tier', () => {
  for (const [name, path] of FORGE_SRC) checkForge(`source ${name}`, buildSourceTiers(), path);
  for (const [name, path] of FORGE_IR) checkForge(`--ir ${name}`, buildIrTiers(), path);
  for (const probe of REVIEW_PROBES) checkForge(`--ir review ${probe}`, buildIrTiers(), join(PROBE_DIR, probe));

  for (const tier of buildIrTiers().filter((t) => t.cmd !== null)) {
    it(`--ir control: ${tier.id} resolves a method_call to a private method named bn254MultiPairing3`, () => {
      expect(compileHex(tier, SHADOW_IR_PATH)).toBe('7b7b937c9c');
    }, SPAWN_TIMEOUT);
  }
});
