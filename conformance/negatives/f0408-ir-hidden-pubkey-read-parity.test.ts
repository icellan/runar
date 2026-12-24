import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { LockingScript, UnlockingScript } from '@bsv/sdk';
import {
  CONSENSUS_SPEND_CONTEXT,
  newConsensusSpend,
} from '../../packages/runar-testing/src/consensus-spend.js';
import { compile } from '../../packages/runar-compiler/src/index.js';
import { buildIrTiers, compileHex, judge, type Tier } from './tier-harness.js';

/**
 * F-0408 (CL-BUG-066) -- an `--ir` program may not copy a PubKey parameter
 * anywhere while its script leaves out that parameter's width gate.
 *
 * The #180 / #213 / D13 gate exempts a PubKey parameter whose every use
 * reaches checkSig, checkMultiSig or hash160, and it finds the uses by
 * following `load_param` bindings of the parameter. Each input below reaches
 * the key by a name instead, so the script carried no gate and, run on
 * @bsv/sdk Spend, accepted the key extended to 34 bytes, which the body then
 * splices into `cat`.
 *
 * The check follows the key by name through every method it reaches and
 * refuses only an ungated parameter that has another use. Reading a parameter
 * by name is not refused by itself: the frontends' branch merge does it
 * (`__merge$0 = @ref:pk`).
 *
 * A raw_script takes operands by stack position, so the width gate itself counts
 * one that declares any input as a use of the key, and there is nothing left to
 * refuse. Its declared arity is trusted: a body that reads below it is not
 * detected.
 *
 * WHAT THIS PROVES: with folding off and on, every `--ir` CLI refuses every
 * probe with one sentence; the raw_script programs compile with the gate and
 * refuse a 34-byte key on Spend; the controls, and the frontend's own ANF of sources
 * that rebind a key in arms, loops and helpers, still compile, to the source
 * script.
 *
 * WHAT IT DOES NOT PROVE: anything about the source path, which does not run
 * this check. The Zig rows need a `runar-zig` built from this source (CI).
 */

/** The TS frontend's fold-off ANF of `source`, and the script it compiles to. */
function frontend(source: string, fileName: string): { ir: string; hex: string } {
  const r = compile(source, { fileName, disableConstantFolding: true });
  expect(r.success, r.diagnostics.map((d) => d.message).join('; ')).toBe(true);
  return { ir: JSON.stringify(r.anf, (_, v) => (typeof v === 'bigint' ? Number(v) : v)), hex: r.scriptHex! };
}

const foldOn = (t: Tier): Tier => ({
  ...t,
  argsFor: (p) => t.argsFor(p).filter((a) => a !== '--disable-constant-folding'),
});
const IR_TIERS = buildIrTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0408-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(doc: unknown): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, 'probe.ir.json');
  writeFileSync(path, typeof doc === 'string' ? doc : JSON.stringify(doc));
  return path;
}

type B = { name: string; value: Record<string, unknown> };
const CTOR = {
  name: 'constructor',
  isPublic: false,
  params: [],
  body: [{ name: 't0', value: { kind: 'call', func: 'super', args: [] } }],
};
const PK = [{ name: 'pk', type: 'PubKey' }];
/** assert(t1 !== "") -- accepts any key the width gate lets through. */
const TAIL: B[] = [
  { name: 'e0', value: { kind: 'load_const', value: '' } },
  { name: 'e1', value: { kind: 'bin_op', op: '!==', left: 't1', right: 'e0', result_type: 'bytes' } },
  { name: 'e2', value: { kind: 'assert', value: 'e1' } },
];
function prog(params: unknown[], body: B[], helpers: unknown[] = []): unknown {
  return {
    contractName: 'Pk',
    parentClass: 'SmartContract',
    properties: [],
    methods: [CTOR, ...helpers, { name: 'unlock', isPublic: true, params, body }],
  };
}
/** `doc` with a readonly property `name`; inlining never hides a slot of that name. */
const withProperty = (name: string, doc: unknown): unknown => ({
  ...(doc as object),
  properties: [{ name, type: 'PubKey', readonly: true }],
});
const unsafe = (doc: unknown): unknown => ({ ...(doc as object), parentClass: 'UnsafeSmartContract' });
const helper = (name: string, params: unknown[], body: B[]) => ({ name, isPublic: false, params, body });
const CAT_T0: B = { name: 't1', value: { kind: 'call', func: 'cat', args: ['t0', 't0'] } };

/** The name of the caller's hidden slot is reserved since F-0987, so these are refused for the name. */
const HIDDEN_SLOT_ERROR = "'pk#@1' is reserved for compiler-generated names and cannot be used as an identifier";

/** Each probe: where the sentence says the key is used, or the `error` that comes first. */
const PROBES: Array<{ name: string; method: string; binding: string; doc: unknown; error?: string }> = [
  {
    name: 'cat(pk, pk) by name',
    method: 'unlock', binding: 't1',
    doc: prog(PK, [{ name: 't1', value: { kind: 'call', func: 'cat', args: ['pk', 'pk'] } }, ...TAIL]),
  },
  {
    name: 'an @ref:pk alias spliced into cat',
    method: 'unlock', binding: 't1',
    doc: prog(PK, [{ name: 't0', value: { kind: 'load_const', value: '@ref:pk' } }, CAT_T0, ...TAIL]),
  },
  {
    name: 'an assert binding named pk before cat(pk, pk) (no slot, so no shadow)',
    method: 'unlock', binding: 't1',
    doc: prog(PK, [
      { name: 'c0', value: { kind: 'load_const', value: true } },
      { name: 'pk', value: { kind: 'assert', value: 'c0' } },
      { name: 't1', value: { kind: 'call', func: 'cat', args: ['pk', 'pk'] } },
      ...TAIL,
    ]),
  },
  {
    name: 'a rebinding in one arm only, read by name after the if',
    method: 'unlock', binding: 't1',
    doc: prog(PK, [
      { name: 'c0', value: { kind: 'load_const', value: true } },
      {
        name: 't9',
        value: {
          kind: 'if', cond: 'c0',
          then: [{ name: 'pk', value: { kind: 'load_const', value: 'aa' } }],
          else: [],
        },
      },
      { name: 't1', value: { kind: 'call', func: 'cat', args: ['pk', 'pk'] } },
      ...TAIL,
    ]),
  },
  {
    name: 'a private helper whose parameter k is spliced by name (cat(k, k))',
    method: 'h', binding: 'h1',
    doc: prog(
      PK,
      [
        { name: 't0', value: { kind: 'load_param', name: 'pk' } },
        { name: 't1', value: { kind: 'method_call', object: 'this', method: 'h', args: ['t0'] } },
        ...TAIL,
      ],
      [helper('h', [{ name: 'k', type: 'PubKey' }], [{ name: 'h1', value: { kind: 'call', func: 'cat', args: ['k', 'k'] } }])],
    ),
  },
  {
    name: "pk_zero_helper_load: a helper loads the caller's pk without declaring it",
    method: 'h', binding: 'h1',
    doc: prog(
      PK,
      [{ name: 't1', value: { kind: 'method_call', object: 'this', method: 'h', args: [] } }, ...TAIL],
      [helper('h', [], [
        { name: 'h0', value: { kind: 'load_param', name: 'pk' } },
        { name: 'h1', value: { kind: 'call', func: 'cat', args: ['h0', 'h0'] } },
      ])],
    ),
  },
  {
    name: "alias_load_helper_load: a helper loads the caller's temp a = load_param pk",
    method: 'h', binding: 'h1',
    doc: prog(
      PK,
      [
        { name: 'a', value: { kind: 'load_param', name: 'pk' } },
        { name: 't1', value: { kind: 'method_call', object: 'this', method: 'h', args: [] } },
        ...TAIL,
      ],
      [helper('h', [], [
        { name: 'h0', value: { kind: 'load_param', name: 'a' } },
        { name: 'h1', value: { kind: 'call', func: 'cat', args: ['h0', 'h0'] } },
      ])],
    ),
  },
  {
    name: "a nested helper loads the calling helper's PubKey parameter k without declaring it",
    method: 'h2', binding: 'g1',
    doc: prog(
      PK,
      [
        { name: 't0', value: { kind: 'load_param', name: 'pk' } },
        { name: 't1', value: { kind: 'method_call', object: 'this', method: 'h', args: ['t0'] } },
        ...TAIL,
      ],
      [
        helper('h2', [], [
          { name: 'g0', value: { kind: 'load_param', name: 'k' } },
          { name: 'g1', value: { kind: 'call', func: 'cat', args: ['g0', 'g0'] } },
        ]),
        helper('h', [{ name: 'k', type: 'PubKey' }], [
          { name: 'f0', value: { kind: 'method_call', object: 'this', method: 'h2', args: [] } },
        ]),
      ],
    ),
  },
  {
    name: "a helper loads a caller temp named like another public method's bigint parameter",
    method: 'h', binding: 'h1',
    doc: {
      contractName: 'Pk',
      parentClass: 'SmartContract',
      properties: [],
      methods: [
        CTOR,
        helper('h', [], [
          { name: 'h0', value: { kind: 'load_param', name: 'a' } },
          { name: 'h1', value: { kind: 'call', func: 'cat', args: ['h0', 'h0'] } },
        ]),
        {
          name: 'unlock', isPublic: true, params: PK,
          body: [
            { name: 'a', value: { kind: 'load_param', name: 'pk' } },
            { name: 't1', value: { kind: 'method_call', object: 'this', method: 'h', args: [] } },
            ...TAIL,
          ],
        },
        {
          name: 'other', isPublic: true, params: [{ name: 'a', type: 'bigint' }],
          body: [
            { name: 'o0', value: { kind: 'load_param', name: 'a' } },
            { name: 'o1', value: { kind: 'load_const', value: 0 } },
            { name: 'o2', value: { kind: 'bin_op', op: '===', left: 'o0', right: 'o1' } },
            { name: 'o3', value: { kind: 'assert', value: 'o2' } },
          ],
        },
      ],
    },
  },
  {
    name: 'a public method loads its own temp alias of pk by name',
    method: 'unlock', binding: 't1',
    doc: prog(PK, [
      { name: 'a', value: { kind: 'load_param', name: 'pk' } },
      { name: 't0', value: { kind: 'load_param', name: 'a' } },
      CAT_T0,
      ...TAIL,
    ]),
  },
  {
    name: "a helper that declares its parameter ByteString splices the key by name",
    method: 'h', binding: 'h1',
    doc: prog(
      PK,
      [
        { name: 't0', value: { kind: 'load_param', name: 'pk' } },
        { name: 't1', value: { kind: 'method_call', object: 'this', method: 'h', args: ['t0'] } },
        ...TAIL,
      ],
      [helper('h', [{ name: 'k', type: 'ByteString' }], [{ name: 'h1', value: { kind: 'call', func: 'cat', args: ['k', 'k'] } }])],
    ),
  },
  ...['_newAmount', 'txPreimage'].map((injected) => ({
    name: `a nested helper loads the calling helper's parameter named ${injected}`,
    method: 'h2', binding: 'g1',
    doc: prog(
      PK,
      [
        { name: 't0', value: { kind: 'load_param', name: 'pk' } },
        { name: 't1', value: { kind: 'method_call', object: 'this', method: 'h', args: ['t0'] } },
        ...TAIL,
      ],
      [
        helper('h2', [], [
          { name: 'g0', value: { kind: 'load_param', name: injected } },
          { name: 'g1', value: { kind: 'call', func: 'cat', args: ['g0', 'g0'] } },
        ]),
        helper('h', [{ name: injected, type: 'ByteString' }], [
          { name: 'f0', value: { kind: 'method_call', object: 'this', method: 'h2', args: [] } },
        ]),
      ],
    ),
  })),
  {
    name: "a helper reads the caller's pk through load_prop",
    method: 'h', binding: 'h1',
    doc: prog(
      PK,
      [{ name: 't1', value: { kind: 'method_call', object: 'this', method: 'h', args: [] } }, ...TAIL],
      [helper('h', [], [
        { name: 'h0', value: { kind: 'load_prop', name: 'pk' } },
        { name: 'h1', value: { kind: 'call', func: 'cat', args: ['h0', 'h0'] } },
      ])],
    ),
  },
  {
    name: "a helper returns the key it read by name and the caller splices it",
    method: 'unlock', binding: 't1',
    doc: prog(
      PK,
      [
        { name: 'ta', value: { kind: 'load_const', value: '@ref:pk' } },
        { name: 't0', value: { kind: 'method_call', object: 'this', method: 'h', args: ['ta'] } },
        CAT_T0,
        ...TAIL,
      ],
      [helper('h', [{ name: 'k', type: 'PubKey' }], [{ name: 'h0', value: { kind: 'load_param', name: 'k' } }])],
    ),
  },
  {
    name: 'the key leaves an if as the value of its arms',
    method: 'unlock', binding: 't1',
    doc: prog(PK, [
      { name: 'c0', value: { kind: 'load_const', value: true } },
      {
        name: 't0',
        value: {
          kind: 'if', cond: 'c0',
          then: [{ name: 'a0', value: { kind: 'load_const', value: '@ref:pk' } }],
          else: [{ name: 'a1', value: { kind: 'load_const', value: 'aa' } }],
        },
      },
      CAT_T0,
      ...TAIL,
    ]),
  },
  {
    name: "a branch merge's copy of the key is spliced in the arm",
    method: 'unlock', binding: 'm0',
    doc: prog(PK, [
      { name: 'c0', value: { kind: 'load_const', value: true } },
      {
        name: 't9',
        value: {
          kind: 'if', cond: 'c0', results: ['pk'],
          then: [
            { name: '__merge$0', value: { kind: 'load_const', value: '@ref:pk' } },
            { name: 'm0', value: { kind: 'call', func: 'cat', args: ['__merge$0', '__merge$0'] } },
            { name: 'm1', value: { kind: 'load_const', value: '' } },
            { name: 'm2', value: { kind: 'bin_op', op: '!==', left: 'm0', right: 'm1', result_type: 'bytes' } },
            { name: 'm3', value: { kind: 'assert', value: 'm2' } },
            { name: 'pk', value: { kind: 'load_const', value: '@ref:__merge$0' } },
          ],
          else: [
            { name: '__merge$0', value: { kind: 'load_const', value: '@ref:pk' } },
            { name: 'pk', value: { kind: 'load_const', value: '@ref:__merge$0' } },
          ],
        },
      },
      { name: 't1', value: { kind: 'load_const', value: 'aa' } },
      ...TAIL,
    ]),
  },
  {
    name: 'the key is merged back under its own name and then spliced by name',
    method: 'unlock', binding: 't1',
    doc: prog(PK, [
      { name: 'c0', value: { kind: 'load_const', value: true } },
      {
        name: 't9',
        value: {
          kind: 'if', cond: 'c0', results: ['pk'],
          then: [
            { name: '__merge$0', value: { kind: 'load_const', value: '@ref:pk' } },
            { name: 'pk', value: { kind: 'load_const', value: '@ref:__merge$0' } },
          ],
          else: [
            { name: '__merge$0', value: { kind: 'load_const', value: '@ref:pk' } },
            { name: 'pk', value: { kind: 'load_const', value: '@ref:__merge$0' } },
          ],
        },
      },
      { name: 't1', value: { kind: 'call', func: 'cat', args: ['pk', 'pk'] } },
      ...TAIL,
    ]),
  },
  ...(['load_param', 'load_prop'] as const).map((kind) => ({
    name: `a helper hides the caller's pk behind its own and reads the hidden slot (${kind} pk#@1)`,
    method: 'h', binding: 'h1', error: HIDDEN_SLOT_ERROR,
    doc: prog(
      PK,
      [{ name: 't1', value: { kind: 'method_call', object: 'this', method: 'h', args: [] } }, ...TAIL],
      [helper('h', [], [
        { name: 'pk', value: { kind: 'load_const', value: 'aa' } },
        { name: 'h0', value: { kind, name: 'pk#@1' } },
        { name: 'h1', value: { kind: 'call', func: 'cat', args: ['h0', 'h0'] } },
      ])],
    ),
  })),
  // Security scan of the first version: a binding that leaves no stack slot
  // satisfies the "bound earlier" rule, and an operand naming it then finds an
  // OUTER slot of that name.
  ...(['pk#@1', 'k'] as const).map((outer) => ({
    name: `a helper binds ${outer} to an assert and splices the caller's slot of that name`,
    method: 'h', binding: 'h1', ...(outer === 'pk#@1' ? { error: HIDDEN_SLOT_ERROR } : {}),
    doc: withProperty('k', prog(
      PK,
      [
        ...(outer === 'k' ? [{ name: 'k', value: { kind: 'load_param', name: 'pk' } }] : []),
        { name: 't1', value: { kind: 'method_call', object: 'this', method: 'h', args: [] } },
        ...TAIL,
      ],
      [helper('h', [], [
        { name: 'pk', value: { kind: 'load_const', value: 'aa' } },
        { name: 'c0', value: { kind: 'load_const', value: true } },
        { name: outer, value: { kind: 'assert', value: 'c0' } },
        { name: 'h0', value: { kind: 'load_const', value: `@ref:${outer}` } },
        { name: 'h1', value: { kind: 'call', func: 'cat', args: ['h0', 'h0'] } },
      ])],
    )),
  })),
  ...(['assert', 'array_literal'] as const).map((kind) => ({
    name: `a helper leaves the key under z, and the caller's own z (${kind}) has no slot`,
    method: 'unlock', binding: 't1',
    doc: prog(
      PK,
      [
        { name: 't0', value: { kind: 'load_param', name: 'pk' } },
        { name: 'tx', value: { kind: 'method_call', object: 'this', method: 'h', args: ['t0'] } },
        { name: 'c0', value: { kind: 'load_const', value: true } },
        { name: 'z', value: kind === 'assert' ? { kind, value: 'c0' } : { kind, elements: ['c0'] } },
        { name: 't1', value: { kind: 'call', func: 'cat', args: ['z', 'z'] } },
        ...TAIL,
      ],
      [helper('h', [{ name: 'k', type: 'PubKey' }], [
        { name: 'z', value: { kind: 'load_const', value: '@ref:k' } },
        { name: 'h1', value: { kind: 'load_const', value: 'aa' } },
      ])],
    ),
  })),
  {
    name: "a helper ends in an assert named like the caller's key slot, which becomes its result",
    method: 'unlock', binding: 't1',
    doc: withProperty('k', prog(
      PK,
      [
        { name: 'k', value: { kind: 'load_param', name: 'pk' } },
        { name: 't0', value: { kind: 'method_call', object: 'this', method: 'h', args: [] } },
        CAT_T0,
        ...TAIL,
      ],
      [helper('h', [], [
        { name: 'c0', value: { kind: 'load_const', value: true } },
        { name: 'k', value: { kind: 'assert', value: 'c0' } },
      ])],
    )),
  },
];

const SENTENCE = (method: string, binding: string): string =>
  `IR validation: method 'unlock': PubKey parameter 'pk' is used by binding '${binding}' of method '${method}' ` +
  'outside checkSig / checkMultiSig / hash160, and is reached there by name, not through load_param of the parameter; ' +
  'its width gate (#180/#213) would be left out';

/** @bsv/sdk Spend under consensus rules; a thrown validation error is a failed spend. */
function accepts(lockingHex: string, unlockingHex: string): boolean {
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
const KEY33 = '21' + '02' + '11'.repeat(32);
const KEY34 = '22' + '02' + '11'.repeat(33);

/**
 * A raw_script takes its operands by stack position, so one with inputs makes
 * the key gated (f0408-asm-pubkey-width-gate-parity.test.ts has the source
 * side).
 */
const RAW_SCRIPT_GATED: Array<{ name: string; doc: unknown }> = [
  {
    name: 'a raw_script consumes the parameter itself',
    doc: unsafe(prog(PK, [{ name: 't1', value: { kind: 'raw_script', bytes: '767e', in_arity: 1, out_arity: 1 } }, ...TAIL])),
  },
  {
    name: 'a raw_script consumes loaded copies of the key',
    doc: unsafe(prog(PK, [
      { name: 't0', value: { kind: 'load_param', name: 'pk' } },
      { name: 'u0', value: { kind: 'load_param', name: 'pk' } },
      { name: 't1', value: { kind: 'raw_script', bytes: '7e', in_arity: 2, out_arity: 1 } },
      ...TAIL,
    ])),
  },
  {
    name: "a raw_script in a helper consumes the caller's key",
    doc: unsafe(prog(
      PK,
      [{ name: 't1', value: { kind: 'method_call', object: 'this', method: 'h', args: [] } }, ...TAIL],
      [helper('h', [], [{ name: 'h1', value: { kind: 'raw_script', bytes: '767e', in_arity: 1, out_arity: 1 } }])],
    )),
  },
];

/** Controls the rule must not refuse: load_param twins and frontend-shaped rebinding. */
const CONTROLS: Array<{ name: string; doc: unknown }> = [
  {
    name: 'load_param pk, then cat (gated by the existing rule)',
    doc: prog(PK, [{ name: 't0', value: { kind: 'load_param', name: 'pk' } }, CAT_T0, ...TAIL]),
  },
  {
    name: 'both arms rebind pk, the frontends\' merge reads @ref:pk after the rebinding',
    doc: prog(
      [...PK, { name: 'sig', type: 'Sig' }, { name: 'flip', type: 'boolean' }],
      [
        { name: 't0', value: { kind: 'load_param', name: 'flip' } },
        {
          name: 't3',
          value: {
            kind: 'if', cond: 't0', results: ['pk'],
            then: [
              { name: 't1', value: { kind: 'load_const', value: '02' + 'aa'.repeat(32) } },
              { name: 'pk', value: { kind: 'load_const', value: '@ref:t1' } },
              { name: '__merge$0', value: { kind: 'load_const', value: '@ref:pk' } },
              { name: 'pk', value: { kind: 'load_const', value: '@ref:__merge$0' } },
            ],
            else: [
              { name: 't2', value: { kind: 'load_const', value: '03' + 'bb'.repeat(32) } },
              { name: 'pk', value: { kind: 'load_const', value: '@ref:t2' } },
              { name: '__merge$0', value: { kind: 'load_const', value: '@ref:pk' } },
              { name: 'pk', value: { kind: 'load_const', value: '@ref:__merge$0' } },
            ],
          },
        },
        { name: 't4', value: { kind: 'load_param', name: 'sig' } },
        { name: 't5', value: { kind: 'load_param', name: 'pk' } },
        { name: 't6', value: { kind: 'call', func: 'checkSig', args: ['t4', 't5'] } },
        { name: 't7', value: { kind: 'assert', value: 't6' } },
      ],
    ),
  },
  {
    name: 'a helper reads its own PubKey parameter through load_param, and its own loop iterator',
    doc: prog(
      [...PK, { name: 'sig', type: 'Sig' }],
      [
        { name: 't0', value: { kind: 'load_param', name: 'sig' } },
        { name: 'ta', value: { kind: 'load_param', name: 'pk' } },
        { name: 'tb', value: { kind: 'method_call', object: 'this', method: 'v', args: ['t0', 'ta'] } },
        { name: 'tc', value: { kind: 'assert', value: 'tb' } },
      ],
      [helper('v', [{ name: 's', type: 'Sig' }, { name: 'k', type: 'PubKey' }], [
        {
          name: 'l0',
          value: {
            kind: 'loop', count: 2, iterVar: 'i', start: 0, step: 1,
            body: [{ name: 'l1', value: { kind: 'load_param', name: 'i' } }],
          },
        },
        { name: 'v0', value: { kind: 'load_param', name: 's' } },
        { name: 'v1', value: { kind: 'load_param', name: 'k' } },
        { name: 'v2', value: { kind: 'call', func: 'checkSig', args: ['v0', 'v1'] } },
      ])],
    ),
  },
  {
    name: 'a raw_script that takes no input beside a verified key',
    doc: unsafe(prog(
      [...PK, { name: 'sig', type: 'Sig' }],
      [
        { name: 't0', value: { kind: 'load_param', name: 'sig' } },
        { name: 't1', value: { kind: 'load_param', name: 'pk' } },
        { name: 't2', value: { kind: 'call', func: 'checkSig', args: ['t0', 't1'] } },
        { name: 't3', value: { kind: 'assert', value: 't2' } },
        { name: 't4', value: { kind: 'raw_script', bytes: '51', in_arity: 0, out_arity: 1 } },
      ],
    )),
  },
  {
    name: 'a helper splices its own temporaries, named like the caller\'s copies of the key',
    doc: prog(
      [...PK, { name: 'sig', type: 'Sig' }],
      [
        { name: 't0', value: { kind: 'load_param', name: 'pk' } },
        { name: 't2', value: { kind: 'load_const', value: '@ref:t0' } },
        { name: 't3', value: { kind: 'load_const', value: '@ref:t0' } },
        { name: 't5', value: { kind: 'load_param', name: 'sig' } },
        { name: 't6', value: { kind: 'method_call', object: 'this', method: 'h', args: [] } },
        { name: 't7', value: { kind: 'load_const', value: '' } },
        { name: 't8', value: { kind: 'bin_op', op: '!==', left: 't6', right: 't7', result_type: 'bytes' } },
        { name: 't9', value: { kind: 'assert', value: 't8' } },
        { name: 'ta', value: { kind: 'call', func: 'checkSig', args: ['t5', 't2'] } },
        { name: 'tb', value: { kind: 'assert', value: 'ta' } },
        { name: 'tc', value: { kind: 'call', func: 'hash160', args: ['t3'] } },
        { name: 'td', value: { kind: 'bin_op', op: '!==', left: 'tc', right: 't7', result_type: 'bytes' } },
        { name: 'te', value: { kind: 'assert', value: 'td' } },
      ],
      [helper('h', [], [
        { name: 't1', value: { kind: 'load_const', value: true } },
        {
          name: 't2',
          value: {
            kind: 'if', cond: 't1',
            then: [{ name: 'a0', value: { kind: 'load_const', value: 'aa' } }],
            else: [{ name: 'a1', value: { kind: 'load_const', value: 'bb' } }],
          },
        },
        { name: 't3', value: { kind: 'load_const', value: '@ref:t2' } },
        { name: 't4', value: { kind: 'call', func: 'cat', args: ['t3', 't3'] } },
      ])],
    ),
  },
  {
    name: 'the key is read by name, but only hashed and checked',
    doc: prog(
      [...PK, { name: 'sig', type: 'Sig' }],
      [
        { name: 't0', value: { kind: 'call', func: 'hash160', args: ['pk'] } },
        { name: 't1', value: { kind: 'load_const', value: 'aa' } },
        { name: 't2', value: { kind: 'bin_op', op: '!==', left: 't0', right: 't1', result_type: 'bytes' } },
        { name: 't3', value: { kind: 'assert', value: 't2' } },
        { name: 't4', value: { kind: 'call', func: 'checkSig', args: ['sig', 'pk'] } },
        { name: 't5', value: { kind: 'assert', value: 't4' } },
      ],
    ),
  },
];

/** Sources whose ANF reads a rebound key by name, or keeps it beside other bytes. */
const SOURCES: Record<string, string> = {
  'both arms, one nested': 'if (f) { pk = this.a; } else { if (g) { pk = this.b; } } assert(checkSig(sig, pk));',
  'both arms, nested in the then arm': 'if (f) { if (g) { pk = this.b; } } else { pk = this.a; } assert(checkSig(sig, pk));',
  'a loop in one arm': 'if (f) { for (let i = 0n; i < 2n; i++) { pk = this.a; } } else { pk = this.b; } assert(checkSig(sig, pk));',
  'an alias restored after a rebinding': 'let s = pk; pk = this.a; if (g) { pk = s; } assert(checkSig(sig, pk));',
  'a helper that rebinds its own key': 'assert(this.rebind(sig, pk, f, g));',
  'a rebound key spliced (gated)': 'if (f) { if (g) { pk = this.b; } } else { pk = this.a; } assert(cat(pk, pk) !== this.a); assert(checkSig(sig, pk));',
  'a readonly property named like the parameter': 'assert(cat(this.pk, this.pk) !== this.a); assert(checkSig(sig, pk));',
};

const STATEFUL = `import { StatefulSmartContract, assert, checkSig, cat } from 'runar-lang';
import type { ByteString, PubKey, Sig } from 'runar-lang';
class State extends StatefulSmartContract {
  readonly a: ByteString;
  pk: PubKey;
  constructor(a: ByteString, pk: PubKey) {
    super(a, pk);
    this.a = a;
    this.pk = pk;
  }
  private twice(): ByteString { return cat(this.pk, this.pk); }
  public go(sig: Sig, pk: PubKey) {
    assert(this.twice() !== this.a);
    assert(checkSig(sig, pk));
  }
}`;

function contract(statements: string): string {
  return `import { SmartContract, assert, checkSig, cat } from 'runar-lang';
import type { PubKey, Sig } from 'runar-lang';
class Rebind extends SmartContract {
  readonly a: PubKey;
  readonly b: PubKey;
  readonly pk: PubKey;
  constructor(a: PubKey, b: PubKey, pk: PubKey) {
    super(a, b, pk);
    this.a = a;
    this.b = b;
    this.pk = pk;
  }
  private rebind(s: Sig, k: PubKey, f: boolean, g: boolean): boolean {
    if (f) { k = this.a; } else { if (g) { k = this.b; } }
    return checkSig(s, k);
  }
  public unlock(sig: Sig, pk: PubKey, f: boolean, g: boolean) {
    ${statements}
  }
}`;
}

describe('F-0408: an --ir read of a PubKey the width gate cannot see is refused by every tier', () => {
  it('has all seven IR tiers', () => {
    expect(IR_TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of PROBES) {
    it(`refused: ${c.name}`, () => {
      const path = write(c.doc);
      const want = c.error ?? SENTENCE(c.method, c.binding);
      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const on of [false, true]) {
        for (const tier of IR_TIERS) {
          const key = `${tier.id}/fold-${on ? 'on' : 'off'}`;
          const r = judge(on ? foldOn(tier) : tier, path);
          if (r.verdict === 'rejected') {
            got[key] = r.diag.includes(want) ? 'rejected' : `rejected with wrong diagnostic: ${r.diag.slice(-220)}`;
          } else {
            // Show what accepting means: the script lets a spender extend the key.
            const hex = r.diag.split('\n').pop()!.trim();
            got[key] = `ACCEPTED ${hex} (accepts a 34-byte key: ${accepts(hex, KEY34)})`;
          }
          expected[key] = 'rejected';
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  for (const c of RAW_SCRIPT_GATED) {
    it(`accepted with the width gate: ${c.name}`, () => {
      const path = write(c.doc);
      const got: Record<string, string> = {};
      for (const tier of IR_TIERS) got[tier.id] = compileHex(tier, path);
      expect(new Set(Object.values(got)).size, JSON.stringify(got)).toBe(1);
      expect(got.ts!.startsWith('768201219d75'), got.ts).toBe(true);
      expect([accepts(got.ts!, KEY33), accepts(got.ts!, KEY34)]).toEqual([true, false]);
    }, 900_000);
  }

  for (const c of CONTROLS) {
    it(`control, accepted with one hex: ${c.name}`, () => {
      const path = write(c.doc);
      const got: Record<string, string> = {};
      for (const tier of IR_TIERS) got[tier.id] = compileHex(tier, path);
      expect(new Set(Object.values(got)).size, JSON.stringify(got)).toBe(1);
    }, 900_000);
  }

  for (const [name, statements] of Object.entries(SOURCES)) {
    it(`frontend ANF, --ir equals the source script: ${name}`, () => {
      const { ir, hex } = frontend(contract(statements), 'Rebind.runar.ts');
      const path = write(ir);
      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const tier of IR_TIERS) {
        got[tier.id] = compileHex(tier, path);
        expected[tier.id] = hex;
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  it('a mutable property named like the key: load_prop pk in a helper is the state, load_param pk is the key', () => {
    const { ir, hex } = frontend(STATEFUL, 'State.runar.ts');
    const honest = write(ir);
    const twin = ir.replaceAll('{"kind":"load_prop","name":"pk"}', '{"kind":"load_param","name":"pk"}');
    expect(twin).not.toBe(ir);
    const hidden = write(twin);
    const got: Record<string, unknown> = {};
    const expected: Record<string, unknown> = {};
    for (const tier of IR_TIERS) {
      const r = judge(tier, hidden);
      got[tier.id] = [compileHex(tier, honest) === hex, r.verdict, r.diag.includes("of method 'twice' outside checkSig")];
      expected[tier.id] = [true, 'rejected', true];
    }
    expect(got).toEqual(expected);
  }, 900_000);
});
