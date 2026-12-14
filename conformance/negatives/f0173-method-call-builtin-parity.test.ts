import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { compile } from '../../packages/runar-compiler/src/index.js';
import { buildIrTiers, buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

/**
 * F-0173 (CL-BUG-078) -- a `method_call` whose method is not a private method
 * of the contract is refused by every tier, on the `--ir` path AND the source
 * path, with ONE shared sentence:
 *
 *   method_call '<name>' does not name a private method of this contract; a
 *   builtin is a 'call', where the IR rules that guard it apply
 *
 * (the `--ir` gates prefix it with "IR validation: method '<m>': ").
 *
 * The defect. Every tier's stack lowerer resolved a `method_call` as: the
 * `getStateScript` intrinsic, else an inlined private method, else -- falling
 * through -- the BUILTIN of that name, exactly as if the node had been a
 * `call`. Every `--ir` rule that guards a builtin is keyed on kind `call`:
 * F-286 / N-205's verifyRabinSig key provenance, D14's checked-preimage rule
 * for extractors, D26's locktime-domain pin, builtin arity, `super` only in
 * the constructor. Spelled as a `method_call`, the same node skipped all of
 * them and lowered to the same bytes. Measured at HEAD 6bb87f577, all seven
 * `--ir` CLIs compiled the security-relevant probes below; the call-form twin
 * of each was refused. The Rabin probe is the exploit: its modulus is a
 * spending parameter, and its HEAD script (one hex in all seven tiers)
 * ACCEPTED, on @bsv/sdk Spend, the unlock `msg='pay attacker', sig=0,
 * padding='', n=1` -- a forged Rabin signature for any message (the audit
 * recorded the same verdict from bitcoin-sv policy and consensus).
 *
 * The source path reaches the same fall-through: `this.<publicMethod>(...)`
 * lowers to a `method_call` naming a PUBLIC method, and when that name is a
 * builtin (PubBuiltin below) HEAD compiled the builtin in all seven tiers and
 * silently dropped the public method's own asserts. The fall-through in every
 * lowerer is therefore an error now (the IR gates refuse earlier and name the
 * method). `getStateScript` is not exempt: the frontends lower
 * `this.getStateScript()` to the `get_state_script` kind, never to a
 * `method_call`, so that spelling is refused like any other non-private name,
 * and a private helper that happens to be named `getStateScript` is inlined
 * like any other private helper (it used to be replaced by the intrinsic).
 *
 * What this proves, fold ON and fold OFF:
 *   - per `--ir` tier, the audit probes, verbatim (sourceLoc stripped), are
 *     refused with the shared sentence naming the method and the target: the
 *     Rabin forgery (modulus = load_param), D14 (extractAmount of an unchecked
 *     ByteString), D26 (extractLocktime lower bound with no pin), `super`
 *     called from a public method, and a 1-argument `cat`;
 *   - the rule is not keyed on WHICH guard was skipped: a `method_call` to
 *     verifyRabinSig with a PROPERTY key (a program the call form accepts) is
 *     refused too, as is the same node in a then-arm, an else-arm, a loop body
 *     and a private method's body, a `method_call` naming a PUBLIC method, and
 *     a `method_call getStateScript` in a stateless contract;
 *   - a private helper named `getStateScript` compiles to the same hex as the
 *     same helper named `check`, in every `--ir` tier;
 *   - per `--source` tier: PubBuiltin and a call to a non-builtin public method
 *     are refused with the shared sentence; a private helper NAMED like a
 *     builtin, and an honest contract with a builtin `call` plus a private
 *     helper `method_call`, compile to one hex across tiers, and each tier's
 *     own `--emit-ir` of them compiles through its own `--ir`;
 *   - `--ir` controls compile with one hex across all seven tiers: the
 *     frontend's own ANF of an honest Rabin contract (the call form), and of a
 *     contract whose private helper is reached by a real `method_call`.
 * What it does NOT prove:
 *   - the exploit itself: a refused program has no script to execute. It was
 *     executed on the pre-fix bytes and is recorded in the remediation report;
 *   - that accepted programs keep their bytes: measured by a sweep of every
 *     tracked source, recorded in the remediation report;
 *   - the library entry points (TS compileFromANF, Go checkProgramRules, Rust
 *     validate_ir, Python validate_program, Ruby compile_from_program) are read,
 *     not driven, here; the lowerer refusal backs every entry point anyway;
 *   - for a `method_call` spelling of bn254Pairing / bn254MultiPairing3, Go
 *     keeps its more specific F-0159 / F-0160 diagnostic (that rule runs
 *     first); the other tiers print this one. Both refuse. Go and Ruby also run
 *     the IR gate on source ANF, so their `--source` refusal carries the
 *     "IR validation: method '<m>': " prefix; the sentence is the same.
 */

const CORE = (target: string) =>
  `method_call '${target}' does not name a private method of this contract; ` +
  `a builtin is a 'call', where the IR rules that guard it apply`;
const SENTENCE = (method: string, target: string) => `method '${method}': ${CORE(target)}`;

type Binding = { name: string; value: Record<string, unknown> };
type Ir = { methods: Array<{ name: string; isPublic: boolean; body: Binding[] }> };

const foldOn = (t: Tier): Tier => ({
  ...t,
  argsFor: (p) => t.argsFor(p).filter((a) => a !== '--disable-constant-folding'),
});
const IR_TIERS = buildIrTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0173-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string, fileName = 'probe.ir.json'): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, fileName);
  writeFileSync(path, text);
  return path;
}

function irOf(source: string, fileName: string): Ir {
  const r = compile(source, { fileName, disableConstantFolding: true });
  if (!r.success || !r.anf) throw new Error(`${fileName}: ${r.diagnostics.map((d) => d.message).join('; ')}`);
  return JSON.parse(
    JSON.stringify(r.anf, (k, v: unknown) => {
      if (k === 'sourceLoc') return undefined;
      if (typeof v === 'bigint') return Number(v);
      return v;
    }),
  ) as Ir;
}

/** Rewrite every `call <func>` (at any depth) into `method_call this.<as>`; returns how many. */
function toMethodCall(bindings: Binding[], func: string, as = func): number {
  let count = 0;
  for (const b of bindings) {
    const v = b.value;
    if (v.kind === 'call' && v.func === func) {
      b.value = { kind: 'method_call', object: 'this', method: as, args: v.args };
      count++;
    }
    for (const k of ['then', 'else', 'body'] as const) {
      if (Array.isArray(v[k])) count += toMethodCall(v[k] as Binding[], func, as);
    }
  }
  return count;
}

function mutated(ir: Ir, method: string, func: string, as = func): string {
  const m = ir.methods.find((x) => x.name === method)!;
  expect(toMethodCall(m.body, func, as), `${method} calls ${func}`).toBeGreaterThan(0);
  return JSON.stringify(ir);
}

// ---------------------------------------------------------------------------
// Audit probes, verbatim (runar-audit/claude/probes/worker-tmp/...), sourceLoc
// stripped.

// impl_go_pipeline_1/Rabin.param.mc.ir.json -- the forgery: modulus = load_param n.
const RABIN_PARAM_MC = `{"contractName":"RabinOk","methods":[{"body":[{"name":"t0","value":{"kind":"load_prop","name":"pk"}},{"name":"t1","value":{"args":["t0"],"func":"super","kind":"call"}},{"name":"t2","value":{"kind":"load_prop","name":"pk"}},{"name":"t3","value":{"kind":"update_prop","name":"pk","value":"t2"}}],"isPublic":false,"name":"constructor","params":[{"name":"pk","type":"RabinPubKey"}]},{"body":[{"name":"t0","value":{"kind":"load_param","name":"msg"}},{"name":"t1","value":{"kind":"load_param","name":"sig"}},{"name":"t2","value":{"kind":"load_param","name":"padding"}},{"name":"t3","value":{"kind":"load_param","name":"n"}},{"name":"t4","value":{"kind":"method_call","object":"this","method":"verifyRabinSig","args":["t0","t1","t2","t3"]}},{"name":"t5","value":{"kind":"assert","value":"t4"}}],"isPublic":true,"name":"settle","params":[{"name":"msg","type":"ByteString"},{"name":"sig","type":"RabinSig"},{"name":"padding","type":"ByteString"},{"name":"n","type":"RabinPubKey"}]}],"parentClass":"SmartContract","properties":[{"name":"pk","readonly":true,"type":"RabinPubKey"}]}`;

// impl_go_pipeline_1/D14.mc.ir.json -- extractAmount of an unchecked ByteString.
const D14_MC = `{"contractName":"LtA","methods":[{"body":[{"name":"t0","value":{"kind":"load_prop","name":"h"}},{"name":"t1","value":{"args":["t0"],"func":"super","kind":"call"}},{"name":"t2","value":{"kind":"load_prop","name":"h"}},{"name":"t3","value":{"kind":"update_prop","name":"h","value":"t2"}}],"isPublic":false,"name":"constructor","params":[{"name":"h","type":"bigint"}]},{"body":[{"name":"t0","value":{"kind":"load_param","name":"p"}},{"name":"t1","value":{"kind":"check_preimage","preimage":"t0"}},{"name":"t2","value":{"kind":"assert","value":"t1"}},{"name":"u0","value":{"kind":"load_param","name":"q"}},{"name":"u1","value":{"kind":"method_call","object":"this","method":"extractAmount","args":["u0"]}},{"name":"u2","value":{"kind":"load_const","value":1000}},{"name":"u3","value":{"kind":"bin_op","op":">=","left":"u1","right":"u2"}},{"name":"u4","value":{"kind":"assert","value":"u3"}}],"isPublic":true,"name":"unlock","params":[{"name":"p","type":"SigHashPreimage"},{"name":"f","type":"bigint"},{"name":"q","type":"ByteString"}]}],"parentClass":"SmartContract","properties":[{"name":"h","readonly":true,"type":"bigint"}]}`;

// impl_go_pipeline_1/Lt.nopin.mc.ir.json -- extractLocktime >= h with no domain pin.
const LT_NOPIN_MC = `{"contractName":"LtA","methods":[{"body":[{"name":"t0","value":{"kind":"load_prop","name":"h"}},{"name":"t1","value":{"args":["t0"],"func":"super","kind":"call"}},{"name":"t2","value":{"kind":"load_prop","name":"h"}},{"name":"t3","value":{"kind":"update_prop","name":"h","value":"t2"}}],"isPublic":false,"name":"constructor","params":[{"name":"h","type":"bigint"}]},{"body":[{"name":"t0","value":{"kind":"load_param","name":"p"}},{"name":"t1","value":{"kind":"check_preimage","preimage":"t0"}},{"name":"t2","value":{"kind":"assert","value":"t1"}},{"name":"t8","value":{"kind":"load_param","name":"p"}},{"name":"t9","value":{"kind":"method_call","object":"this","method":"extractLocktime","args":["t8"]}},{"name":"t10","value":{"kind":"load_prop","name":"h"}},{"name":"t11","value":{"kind":"bin_op","left":"t9","op":">=","right":"t10"}},{"name":"t12","value":{"kind":"assert","value":"t11"}},{"name":"t13","value":{"kind":"load_param","name":"p"}},{"name":"t14","value":{"args":["t13"],"func":"extractSequence","kind":"call"}},{"name":"t15","value":{"kind":"load_const","value":4294967295}},{"name":"t16","value":{"kind":"bin_op","left":"t14","op":"!==","right":"t15"}},{"name":"t17","value":{"kind":"assert","value":"t16"}}],"isPublic":true,"name":"unlock","params":[{"name":"p","type":"SigHashPreimage"},{"name":"f","type":"bigint"}]}],"parentClass":"SmartContract","properties":[{"name":"h","readonly":true,"type":"bigint"}]}`;

// impl_zig_pipeline_1/Q.mcsuper.json -- super() called from a public method.
const SUPER_MC = `{"contractName":"Base","methods":[{"body":[{"name":"t0","value":{"kind":"load_prop","name":"h"}},{"name":"t1","value":{"kind":"load_prop","name":"k"}},{"name":"t2","value":{"args":["t0","t1"],"func":"super","kind":"call"}},{"name":"t3","value":{"kind":"load_prop","name":"h"}},{"name":"t4","value":{"kind":"update_prop","name":"h","value":"t3"}},{"name":"t5","value":{"kind":"load_prop","name":"k"}},{"name":"t6","value":{"kind":"update_prop","name":"k","value":"t5"}}],"isPublic":false,"name":"constructor","params":[{"name":"h","type":"Sha256"},{"name":"k","type":"bigint"}]},{"body":[{"name":"s0","value":{"kind":"method_call","object":"this","method":"super","args":[]}},{"name":"t0","value":{"kind":"load_param","name":"x"}},{"name":"t1","value":{"args":["t0"],"func":"sha256","kind":"call"}},{"name":"t2","value":{"kind":"load_prop","name":"h"}},{"name":"t3","value":{"kind":"bin_op","left":"t1","op":"===","result_type":"bytes","right":"t2"}},{"name":"t4","value":{"kind":"assert","value":"t3"}},{"name":"t5","value":{"kind":"load_param","name":"n"}},{"name":"t6","value":{"kind":"load_prop","name":"k"}},{"name":"t7","value":{"kind":"bin_op","left":"t5","op":">","right":"t6"}},{"name":"t8","value":{"kind":"assert","value":"t7"}}],"isPublic":true,"name":"unlock","params":[{"name":"x","type":"ByteString"},{"name":"n","type":"bigint"}]}],"parentClass":"SmartContract","properties":[{"name":"h","readonly":true,"type":"Sha256"},{"name":"k","readonly":true,"type":"bigint"}]}`;

// impl_java_pipeline_2/B_mc_cat1.json -- cat with one argument.
const CAT1_MC = `{"contractName":"Cat","methods":[{"body":[{"name":"t0","value":{"kind":"load_prop","name":"h"}},{"name":"t1","value":{"args":["t0"],"func":"super","kind":"call"}},{"name":"t2","value":{"kind":"load_prop","name":"h"}},{"name":"t3","value":{"kind":"update_prop","name":"h","value":"t2"}}],"isPublic":false,"name":"constructor","params":[{"name":"h","type":"Sha256"}]},{"body":[{"name":"t0","value":{"kind":"load_param","name":"a"}},{"name":"t1","value":{"kind":"load_param","name":"b"}},{"name":"t2","value":{"kind":"method_call","object":"this","method":"cat","args":["t0"]}},{"name":"t3","value":{"kind":"call","func":"sha256","args":["t2"]}},{"name":"t4","value":{"kind":"load_prop","name":"h"}},{"name":"t5","value":{"kind":"bin_op","op":"===","left":"t3","right":"t4","result_type":"bytes"}},{"name":"t6","value":{"kind":"assert","value":"t5"}}],"isPublic":true,"name":"unlock","params":[{"name":"a","type":"ByteString"},{"name":"b","type":"ByteString"}]}],"parentClass":"SmartContract","properties":[{"name":"h","readonly":true,"type":"Sha256"}]}`;

// ---------------------------------------------------------------------------
// Honest sources whose frontend ANF is mutated one node at a time.

const RABIN = (body: string, extra = '') => `import { SmartContract, assert, ByteString, RabinSig, RabinPubKey, verifyRabinSig, sha256 } from 'runar-lang';

export class RabinOk extends SmartContract {
  readonly pk: RabinPubKey;
  constructor(pk: RabinPubKey) { super(pk); this.pk = pk; }
${extra}
  public settle(msg: ByteString, sig: RabinSig, padding: ByteString, b: bigint) {
${body}
  }
}
`;

const TOP = RABIN('    assert(verifyRabinSig(msg, sig, padding, this.pk));');
const THEN_ARM = RABIN(
  '    let ok = false;\n    if (b > 0n) { ok = verifyRabinSig(msg, sig, padding, this.pk); } else { ok = b < 0n; }\n    assert(ok);',
);
const ELSE_ARM = RABIN(
  '    let ok = false;\n    if (b > 0n) { ok = b > 5n; } else { ok = verifyRabinSig(msg, sig, padding, this.pk); }\n    assert(ok);',
);
const LOOP = RABIN(
  '    let h = msg;\n    for (let i = 0n; i < 2n; i++) { h = sha256(h); }\n    assert(verifyRabinSig(h, sig, padding, this.pk));',
);
const PRIVATE = RABIN(
  '    assert(this.check(msg, sig, padding));',
  '  private check(m: ByteString, s: RabinSig, p: ByteString): boolean {\n    return verifyRabinSig(m, s, p, this.pk);\n  }',
);
const TWO_PUBLIC = `import { SmartContract, assert, ByteString, Sha256, sha256 } from 'runar-lang';

export class TwoPub extends SmartContract {
  readonly h: Sha256;
  constructor(h: Sha256) { super(h); this.h = h; }
  public a(x: ByteString) { assert(sha256(x) === this.h); }
  public b(x: ByteString) { assert(sha256(x) === this.h); }
}
`;

const IR_BAD: Array<{ name: string; ir: () => string; method: string; target: string }> = [
  { name: 'verifyRabinSig with a spender-supplied modulus (the forgery, audit probe)', ir: () => RABIN_PARAM_MC, method: 'settle', target: 'verifyRabinSig' },
  { name: 'extractAmount of an unchecked ByteString (D14, audit probe)', ir: () => D14_MC, method: 'unlock', target: 'extractAmount' },
  { name: 'extractLocktime lower bound with no pin (D26, audit probe)', ir: () => LT_NOPIN_MC, method: 'unlock', target: 'extractLocktime' },
  { name: 'super from a public method (audit probe)', ir: () => SUPER_MC, method: 'unlock', target: 'super' },
  { name: 'cat with one argument (arity, audit probe)', ir: () => CAT1_MC, method: 'unlock', target: 'cat' },
  { name: 'verifyRabinSig with a PROPERTY key', ir: () => mutated(irOf(TOP, 'RabinOk.runar.ts'), 'settle', 'verifyRabinSig'), method: 'settle', target: 'verifyRabinSig' },
  { name: 'verifyRabinSig in a then-arm', ir: () => mutated(irOf(THEN_ARM, 'RabinOk.runar.ts'), 'settle', 'verifyRabinSig'), method: 'settle', target: 'verifyRabinSig' },
  { name: 'verifyRabinSig in an else-arm', ir: () => mutated(irOf(ELSE_ARM, 'RabinOk.runar.ts'), 'settle', 'verifyRabinSig'), method: 'settle', target: 'verifyRabinSig' },
  { name: 'sha256 in a loop body', ir: () => mutated(irOf(LOOP, 'RabinOk.runar.ts'), 'settle', 'sha256'), method: 'settle', target: 'sha256' },
  { name: "verifyRabinSig in a private method's body", ir: () => mutated(irOf(PRIVATE, 'RabinOk.runar.ts'), 'check', 'verifyRabinSig'), method: 'check', target: 'verifyRabinSig' },
  { name: 'a method_call naming a PUBLIC method', ir: () => mutated(irOf(TWO_PUBLIC, 'TwoPub.runar.ts'), 'b', 'sha256', 'a'), method: 'b', target: 'a' },
  {
    // Review round 1: the kind `get_state_script` here is refused ("only
    // available in StatefulSmartContract"); the method_call spelling compiled.
    name: 'method_call getStateScript in a stateless contract',
    ir: () => {
      const ir = irOf(TOP, 'RabinOk.runar.ts');
      ir.methods.find((m) => m.name === 'settle')!.body.unshift({
        name: 'g0',
        value: { kind: 'method_call', object: 'this', method: 'getStateScript', args: [] },
      });
      return JSON.stringify(ir);
    },
    method: 'settle',
    target: 'getStateScript',
  },
];

/** PRIVATE's frontend ANF with its helper (and the call to it) renamed. */
function renamedHelper(to: string): string {
  const ir = irOf(PRIVATE, 'RabinOk.runar.ts');
  const helper = ir.methods.find((m) => m.name === 'check')!;
  helper.name = to;
  const settle = ir.methods.find((m) => m.name === 'settle')!;
  let count = 0;
  for (const b of settle.body) {
    if (b.value.kind === 'method_call' && b.value.method === 'check') {
      b.value.method = to;
      count++;
    }
  }
  expect(count, 'settle calls the helper once').toBe(1);
  return JSON.stringify(ir);
}

describe('F-0173: an --ir method_call that names no private method is refused by every tier', () => {
  it('has all seven IR tiers', () => {
    expect(IR_TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of IR_BAD) {
    it(`refused: ${c.name}`, () => {
      const path = write(c.ir());
      const want = SENTENCE(c.method, c.target);
      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const on of [false, true]) {
        for (const tier of IR_TIERS) {
          const key = `${tier.id}/fold-${on ? 'on' : 'off'}`;
          const r = judge(on ? foldOn(tier) : tier, path);
          got[key] =
            r.verdict === 'rejected'
              ? r.diag.includes(want)
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-260)}`
              : 'ACCEPTED';
          expected[key] = 'rejected';
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  const GOOD: Array<{ name: string; ir: () => string }> = [
    { name: 'the frontend ANF of an honest Rabin contract (verifyRabinSig as a call)', ir: () => JSON.stringify(irOf(TOP, 'RabinOk.runar.ts')) },
    { name: 'the frontend ANF of a private helper reached by a real method_call', ir: () => JSON.stringify(irOf(PRIVATE, 'RabinOk.runar.ts')) },
    { name: 'the frontend ANF of a loop and if-arms calling builtins', ir: () => JSON.stringify(irOf(THEN_ARM, 'RabinOk.runar.ts')) },
  ];

  it('a private helper named getStateScript is inlined like any other private helper', () => {
    // Review round 1: every lowerer used to replace it with the intrinsic.
    const named = write(renamedHelper('getStateScript'));
    const neutral = write(renamedHelper('check'));
    const got: Record<string, string> = {};
    for (const on of [false, true]) {
      for (const tier of IR_TIERS) {
        const t = on ? foldOn(tier) : tier;
        got[`${tier.id}/fold-${on ? 'on' : 'off'}`] = compileHex(t, named) === compileHex(t, neutral) ? 'same' : 'differs';
      }
    }
    expect(Object.values(got).every((v) => v === 'same'), JSON.stringify(got)).toBe(true);
  }, 900_000);

  for (const c of GOOD) {
    it(`accepted with one hex: ${c.name}`, () => {
      const text = c.ir();
      if (c.name.includes('private helper')) {
        const ir = JSON.parse(text) as Ir;
        const settle = ir.methods.find((m) => m.name === 'settle')!;
        expect(
          settle.body.some((b) => b.value.kind === 'method_call' && b.value.method === 'check'),
          'the control really carries a method_call to the private helper',
        ).toBe(true);
      }
      const path = write(text);
      for (const on of [false, true]) {
        const hexes = new Set<string>();
        for (const tier of IR_TIERS) {
          const hex = compileHex(on ? foldOn(tier) : tier, path);
          expect(hex.length, `${tier.id} control produced no hex`).toBeGreaterThan(0);
          hexes.add(hex);
        }
        expect(hexes.size, `all IR tiers agree on the control (fold ${on ? 'on' : 'off'})`).toBe(1);
      }
    }, 900_000);
  }
});

// ---------------------------------------------------------------------------
// The source path (review round 1).

const SOURCE_TIERS = buildSourceTiers();
const srcFoldOff = (t: Tier): Tier => ({ ...t, argsFor: (p) => [...t.argsFor(p), '--disable-constant-folding'] });

// The reviewer's PubBuiltin, verbatim: `this.hash160(x)` lowers to a
// method_call naming the PUBLIC method hash160, which HEAD compiled as the
// builtin hash160 in all seven tiers (the public method's assert dropped).
const PUB_BUILTIN = `import { SmartContract, assert, ByteString, Sha256, sha256 } from 'runar-lang';

export class PubBuiltin extends SmartContract {
  readonly h: Sha256;
  constructor(h: Sha256) { super(h); this.h = h; }
  public hash160(x: ByteString) { assert(sha256(x) === this.h); }
  public b(x: ByteString) { this.hash160(x); assert(sha256(x) === this.h); }
}
`;

const PUB_CALL = `import { SmartContract, assert, ByteString, Sha256, sha256 } from 'runar-lang';

export class PubCall extends SmartContract {
  readonly h: Sha256;
  constructor(h: Sha256) { super(h); this.h = h; }
  public a(x: ByteString) { assert(sha256(x) === this.h); }
  public b(x: ByteString) { this.a(x); assert(sha256(x) === this.h); }
}
`;

const PRIV_BUILTIN = `import { SmartContract, assert, ByteString, Sha256, sha256 } from 'runar-lang';

export class PrivBuiltin extends SmartContract {
  readonly h: Sha256;
  constructor(h: Sha256) { super(h); this.h = h; }
  private hash160(x: ByteString): boolean { return sha256(x) === this.h; }
  public b(x: ByteString) { assert(this.hash160(x)); }
}
`;

/** The native `--source` tiers' `--emit-ir` (stdout is the IR JSON). */
function emitIr(tier: Tier, path: string, off: boolean): string {
  const args = tier.argsFor(path).map((a) => (a === '--hex' ? '--emit-ir' : a));
  const t: Tier = { ...tier, argsFor: () => (off ? [...args, '--disable-constant-folding'] : args) };
  const r = judge(t, path);
  expect(r.verdict, `${tier.id} --emit-ir`).toBe('accepted');
  const text = r.diag.slice(r.diag.indexOf('{'), r.diag.lastIndexOf('}') + 1);
  JSON.parse(text);
  return text;
}

describe('F-0173: a source method_call that names no private method is refused by every tier', () => {
  it('has all seven source tiers', () => {
    expect(SOURCE_TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  const SRC_BAD = [
    { name: 'PubBuiltin: this.hash160(x) where hash160 is a PUBLIC method', text: PUB_BUILTIN, file: 'PubBuiltin.runar.ts', target: 'hash160' },
    { name: 'a call to a non-builtin public method', text: PUB_CALL, file: 'PubCall.runar.ts', target: 'a' },
  ];
  for (const c of SRC_BAD) {
    it(`refused: ${c.name}`, () => {
      const path = write(c.text, c.file);
      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const off of [false, true]) {
        for (const tier of SOURCE_TIERS) {
          const key = `${tier.id}/fold-${off ? 'off' : 'on'}`;
          const r = judge(off ? srcFoldOff(tier) : tier, path);
          got[key] =
            r.verdict === 'rejected'
              ? r.diag.includes(CORE(c.target))
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-260)}`
              : 'ACCEPTED';
          expected[key] = 'rejected';
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }

  const SRC_GOOD = [
    { name: 'a private helper NAMED like a builtin (hash160)', text: PRIV_BUILTIN, file: 'PrivBuiltin.runar.ts' },
    { name: 'a builtin call plus a private helper method_call', text: PRIVATE, file: 'RabinOk.runar.ts' },
  ];
  for (const c of SRC_GOOD) {
    it(`accepted with one hex, and each tier's --emit-ir compiles through its own --ir: ${c.name}`, () => {
      const path = write(c.text, c.file);
      for (const off of [false, true]) {
        const hexes = new Set<string>();
        for (const tier of SOURCE_TIERS) hexes.add(compileHex(off ? srcFoldOff(tier) : tier, path));
        expect(hexes.size, `all source tiers agree (fold ${off ? 'off' : 'on'})`).toBe(1);
      }
      const refused: Record<string, string> = {};
      for (const off of [false, true]) {
        for (const ir of IR_TIERS) {
          // TS has no --emit-ir on its CLI: its IR is the in-process frontend ANF.
          const text =
            ir.id === 'ts'
              ? JSON.stringify(
                  JSON.parse(
                    JSON.stringify(compile(c.text, { fileName: c.file, disableConstantFolding: off }).anf, (_k, v: unknown) =>
                      typeof v === 'bigint' ? Number(v) : v,
                    ),
                  ),
                )
              : emitIr(SOURCE_TIERS.find((t) => t.id === ir.id)!, path, off);
          const r = judge(ir, write(text));
          if (r.verdict !== 'accepted') refused[`${ir.id}/fold-${off ? 'off' : 'on'}`] = r.diag.slice(-200);
        }
      }
      expect(refused).toEqual({});
    }, 900_000);
  }
});
