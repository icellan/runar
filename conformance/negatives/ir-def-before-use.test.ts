import { describe, it, expect } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { compile, compileFromANF, loadANFFromJSON } from '../../packages/runar-compiler/src/index.js';
import { BrokenTier, IR_TIER_IDS, REPO, Tier, buildIrTiers, buildSourceTiers, compileHex } from './tier-harness.js';
import { isCiEnv } from '../env.js';

/**
 * F-0164 (part A) — `--ir` operands must name an earlier binding on their
 * path, and property names must be unique, in all seven tiers.
 *
 * The rule (shared diagnostics, all tiers; placed so each pinned diagnostic
 * keeps precedence: S2 after every other IR rule and before stack lowering,
 * S1 after stack lowering in ts/rust/python/ruby/java, where an unknown
 * builtin such as bn254MultiPairing3 is refused only by lowering; Go and Zig
 * run both before lowering, and also on their source path):
 *   S1  no two properties share a name;
 *   S2  every operand ref (bin_op left/right, unary_op operand, call /
 *       method_call args (not the method_call object: lowering drops it only
 *       when a slot of that name exists, and Go's F-0159/F-0160 tests pin an
 *       unbound object compiling), if cond,
 *       assert / update_prop value, check_preimage / deserialize_state
 *       preimage, add_output satoshis / stateValues / a preimage that is
 *       present and non-empty, add_raw_output / add_data_output satoshis /
 *       scriptBytes, array_literal elements, `load_const "@ref:x"`) names a
 *       binding made EARLIER in the same block or an enclosing one, an
 *       enclosing loop's iterVar, or a parameter. Parameters are always in
 *       scope: stack lowering seeds them under their own names, and honest
 *       frontend output reads a parameter that a merge block rebinds later on
 *       the same path (n360's `Shadow`: `__merge$0 = load_const
 *       "@ref:count@local"`, then `count@local = ...`). Bindings made inside
 *       an if arm or a loop body do not escape it.
 *
 * KNOWN OPEN, NOT tested here as either refused or accepted (F-0164 R2): the
 * name-keyed rules (F-286 Rabin key provenance, D26 locktime taint) resolve
 * an operand BY NAME over the whole method, stack lowering BY POSITION. Recipe
 * on the oracle-price golden: add a `settle` parameter `n: RabinPubKey`, set
 * verifyRabinSig's key (`t6.args[3]`) to the bare name `n`, and insert a dead
 * `n = load_const 7` right after `t6`. The provenance rule sees the constant;
 * the script rolls the spender's `n` in as the modulus (n = 1, sig = 0 forges
 * any message). Measured: every tier compiles it at rc 0, before and after
 * this rule. S2 cannot refuse it without refusing the honest `Shadow` IR,
 * which has the same structure; closing it needs the name-keyed rules to
 * resolve by position or the frontends to read a shadowed parameter through
 * load_param (with F-0001).
 *
 * Measured safe before it was written: zero hits over each tier's own
 * `--emit-ir` for every conformance fixture in all nine formats, fold on and
 * off; over the TS frontend's ANF for every tracked `.runar.*` source; over
 * the inline contract sources embedded in test files, compiled by every
 * tier with a source path and round-tripped through its `--ir`; and over
 * every tracked IR JSON except pinned negatives that already expect a refusal
 * from an earlier rule.
 *
 * What this proves: every tier refuses each hostile IR below with the shared
 * diagnostic and without crashing; every tier still compiles each control to
 * the golden bytes (or the same bytes as TS); and every tier's own
 * `--emit-ir` of the round-trip sources (Shadow and other parameter-shadowing
 * shapes, plus the golden controls' sources) compiles through its own `--ir`
 * to the bytes its source path emits.
 * What it does NOT prove: R2 (above); that the D25 continuation-binding check
 * resolves a REBOUND name the way stack lowering does; that a private helper
 * cannot leave a binding on the stack that a caller's later ref picks up; or
 * that a `load_param X` cannot read a same-named binding (F-0164 R1 / R3 / R4).
 * Nor one message across tiers for a program with duplicate properties AND a
 * lowering-only error (Go and Zig give S1, the other five lowering's message)
 * or duplicate properties AND an S2 violation (Go and Zig give S1, the other
 * five S2); both refuse. Nor anything about a method_call object that names
 * a LIVE binding: every tier's lowering drops that slot, and no IR rule
 * models it (F-0164 FU-2).
 */

const S2 = (method: string, b: string, ref: string) =>
  `IR validation: method '${method}': binding '${b}' reads '${ref}', which no earlier binding on its path defines; ` +
  'an operand must name a binding made before it in the same or an enclosing block (a parameter is read through load_param)';
const S1 = (prop: string) =>
  `IR validation: property '${prop}' is declared more than once; ` +
  'properties are resolved by name, so one declaration would stand in for the other';

type Binding = { name: string; value: Record<string, unknown> };
type Method = { name: string; params: Array<{ name: string; type: string }>; body: Binding[]; isPublic: boolean };
type Ir = { properties: Array<Record<string, unknown>>; methods: Method[]; [k: string]: unknown };

const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v)) as T;
const mutate = (base: Ir, fn: (ir: Ir) => void): Ir => {
  const ir = clone(base);
  fn(ir);
  return ir;
};
const method = (ir: Ir, name: string): Method => ir.methods.find((m) => m.name === name)!;
const binding = (m: Method, name: string): Binding => {
  const b = m.body.find((x) => x.name === name);
  if (!b) throw new Error(`no binding ${name} in ${m.name}`);
  return b;
};
const indexOf = (m: Method, name: string): number => m.body.findIndex((x) => x.name === name);

const golden = (fixture: string): { ir: Ir; hex: string } => ({
  ir: JSON.parse(readFileSync(join(REPO, `conformance/tests/${fixture}/expected-ir.json`), 'utf8')) as Ir,
  hex: readFileSync(join(REPO, `conformance/tests/${fixture}/expected-script.hex`), 'utf8').trim().toLowerCase(),
});

const ORACLE = golden('oracle-price').ir;

const CASES: Array<{ name: string; ir: Ir; error: string }> = [
  {
    // t10 reads t12 (load_param sig), which is bound later in the same block.
    name: 'forward-reference-to-a-later-binding',
    ir: mutate(ORACLE, (ir) => {
      binding(method(ir, 'settle'), 't10').value.left = 't12';
    }),
    error: S2('settle', 't10', 't12'),
  },
  {
    name: 'reference-to-a-name-nothing-binds',
    ir: mutate(ORACLE, (ir) => {
      (binding(method(ir, 'settle'), 't14').value.args as string[])[1] = 'nowhere';
    }),
    error: S2('settle', 't14', 'nowhere'),
  },
  {
    // A local alias whose target is bound after it.
    name: 'ref-alias-to-a-later-binding',
    ir: mutate(ORACLE, (ir) => {
      binding(method(ir, 'settle'), 'msg').value.value = '@ref:t5';
    }),
    error: S2('settle', 'msg', 't5'),
  },
  {
    // A binding made inside an if arm does not escape it.
    name: 'read-after-if-of-a-name-bound-only-in-an-arm',
    ir: mutate(ORACLE, (ir) => {
      const settle = method(ir, 'settle');
      settle.body.splice(
        indexOf(settle, 't11') + 1,
        0,
        {
          name: 'br',
          value: {
            kind: 'if',
            cond: 't10',
            then: [{ name: 'inner', value: { kind: 'load_const', value: true } }],
            else: [{ name: 'inner', value: { kind: 'load_const', value: true } }],
          },
        },
        { name: 'chk', value: { kind: 'assert', value: 'inner' } },
      );
    }),
    error: S2('settle', 'chk', 'inner'),
  },
  {
    // F-0001 N6a: a private helper reading its caller's temporaries.
    name: 'private-helper-reads-a-caller-binding',
    ir: mutate(ORACLE, (ir) => {
      const settle = method(ir, 'settle');
      settle.body.splice(
        indexOf(settle, 't11') + 1,
        0,
        { name: 'hc', value: { kind: 'method_call', object: 'this', method: 'h', args: [] } },
        { name: 'ha', value: { kind: 'assert', value: 'hc' } },
      );
      ir.methods.push({
        name: 'h',
        params: [],
        isPublic: false,
        body: [{ name: 'r', value: { kind: 'bin_op', op: '>', left: 't8', right: 't9' } }],
      });
    }),
    error: S2('h', 'r', 't8'),
  },
  {
    name: 'duplicate-property-name',
    ir: mutate(ORACLE, (ir) => {
      ir.properties.push({ name: 'receiver', type: 'PubKey', readonly: true });
    }),
    error: S1('receiver'),
  },
];

/** Honest programs: goldens (compiled to their golden bytes) and the
 *  interpreter program that rebinds a helper parameter and then load_params
 *  it. Its sibling n360-shadow-param-rebind is not a control here: it is
 *  stateful with no '_spentOutpointHash' field, so the --ir path refuses it
 *  under D25 before this rule runs (measured before this change). */
const GOLDEN_CONTROLS = [
  'oracle-price',
  'loop-if-merged-locals',
  'branch-merged-locals',
  'private-helper-outputs',
  'param-shadow-branch-arm',
  'bounded-loop',
  'token-ft',
  'stateful-counter',
];
const PROGRAM_CONTROLS = ['n362-inl-helper-param-rebind'];
const program = (name: string): Ir =>
  JSON.parse(readFileSync(join(REPO, `conformance/anf-interpreter/programs/${name}.anf.json`), 'utf8')) as Ir;

/** A method_call whose object names nothing ('c'): still accepted (option c). */
const UNBOUND_OBJECT = mutate(ORACLE, (ir) => {
  const settle = method(ir, 'settle');
  settle.body.splice(
    indexOf(settle, 't11') + 1,
    0,
    { name: 'hc', value: { kind: 'method_call', object: 'c', method: 'h', args: ['t10'] } },
    { name: 'ha', value: { kind: 'assert', value: 'hc' } },
  );
  ir.methods.push({
    name: 'h',
    params: [{ name: 'q', type: 'boolean' }],
    isPublic: false,
    body: [{ name: 'r', value: { kind: 'load_param', name: 'q' } }],
  });
});

/** add_output.preimage is optional on the wire (anf-required-fields.ts keeps it
 *  non-required; every loader defaults it for older payloads): an absent or
 *  null preimage is "none", not a ref. Built from the private-helper-outputs
 *  golden with `partition`'s t15 preimage key deleted / set to null. */
const PREIMAGE_VARIANT = (value: 'absent' | null): Ir =>
  mutate(golden('private-helper-outputs').ir, (ir) => {
    const t15 = binding(method(ir, 'partition'), 't15').value;
    if (value === 'absent') delete t15.preimage;
    else t15.preimage = null;
  });

/** A bare parameter ref that no binding shadows: still accepted (option b). */
const BARE_PARAM = mutate(ORACLE, (ir) => {
  binding(method(ir, 'settle'), 't10').value.left = 'price';
});

const DIR = mkdtempSync(join(tmpdir(), 'f0164-ir-def-before-use-'));
const write = (name: string, ir: unknown): string => {
  const p = join(DIR, `${name}.ir.json`);
  writeFileSync(p, JSON.stringify(ir));
  return p;
};

const TIERS: Tier[] = buildIrTiers();
const available = TIERS.filter((t) => t.cmd !== null);
const SOURCE_TIERS: Tier[] = buildSourceTiers();

/**
 * Round-trip sources: each tier's own `--emit-ir` (fold OFF) must compile
 * through that tier's `--ir` to the bytes its source path emits, and all
 * tiers must agree with TS. `Shadow` is copied verbatim from
 * n360-param-branch-merge-execution-parity.test.ts (`stateful('Shadow', ...)`),
 * the honest shape whose merge block reads a parameter that is rebound later
 * on the same path; `Out` is its stateless-output sibling from that file.
 */
const n360Stateful = (name: string, methodSrc: string) =>
  `import { StatefulSmartContract, assert } from 'runar-lang';
class ${name} extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
${methodSrc}
}
`;
const ROUND_TRIP: Array<{ name: string; src: string }> = [
  {
    name: 'Shadow',
    src: n360Stateful('Shadow', `  public m(count: bigint, c: boolean) {
    if (c) { count = count + 1n; this.count = count; } else { this.count = count; }
    assert(true);
  }`),
  },
  {
    name: 'Out',
    src: n360Stateful('Out', `  public m(x: bigint, c: boolean) {
    if (c) { x = x + 1n; this.addOutput(1000n, x); } else { this.addOutput(1000n, x); }
  }`),
  },
  ...[
    'conformance/anf-interpreter/programs/N360ShadowParamRebind.runar.ts',
    'conformance/anf-interpreter/programs/N362InlHelperParamRebind.runar.ts',
  ].map((f) => ({ name: f.split('/').pop()!.replace('.runar.ts', ''), src: readFileSync(join(REPO, f), 'utf8') })),
  ...[
    'oracle-price',
    'loop-if-merged-locals',
    'branch-merged-locals',
    'private-helper-outputs',
    'param-shadow-branch-arm',
    'bounded-loop',
    'token-ft',
    'stateful-counter',
  ].map((fx) => {
    const rel = (JSON.parse(readFileSync(join(REPO, `conformance/tests/${fx}/source.json`), 'utf8')) as {
      sources: Record<string, string>;
    }).sources['.runar.ts']!;
    return { name: fx, src: readFileSync(join(REPO, `conformance/tests/${fx}`, rel), 'utf8') };
  }),
];

/** Run a tier and return its trimmed stdout; any non-zero exit is an error. */
function stdoutOf(tier: Tier, args: string[]): string {
  if (tier.cmd === null) throw new BrokenTier(`${tier.id}: no toolchain`);
  const argv = [...tier.prefix, ...args];
  const res = spawnSync(tier.cmd, argv, { cwd: tier.cwd, encoding: 'utf-8', timeout: tier.timeoutMs, maxBuffer: 256 * 1024 * 1024 });
  if (res.error || res.status !== 0) {
    throw new Error(`${tier.id} (${argv.join(' ')}) exited ${res.status}: ${`${res.stderr ?? ''}\n${res.stdout ?? ''}`.trim().slice(0, 600)}`);
  }
  return (res.stdout ?? '').trim();
}

/** The TS frontend's fold-OFF ANF as wire JSON (bigints as numbers / `Nn`). */
function tsIrOf(src: string, fileName: string): unknown {
  const r = compile(src, { fileName, disableConstantFolding: true });
  if (!r.success || !r.anf) throw new Error(`${fileName}: ${r.diagnostics.map((d) => d.message).join('; ')}`);
  return JSON.parse(
    JSON.stringify(r.anf, (k, v: unknown) => {
      if (k === 'sourceLoc') return undefined;
      if (typeof v === 'bigint') {
        if (v >= BigInt(Number.MIN_SAFE_INTEGER) && v <= BigInt(Number.MAX_SAFE_INTEGER)) return Number(v);
        return `${v}n`;
      }
      return v;
    }),
  );
}

const tsHex = (ir: unknown): string =>
  compileFromANF(loadANFFromJSON(JSON.stringify(ir)), { disableConstantFolding: true }).scriptHex.toLowerCase();

function runIr(tier: Tier, input: string): { status: number; out: string; diag: string } {
  if (tier.cmd === null) throw new BrokenTier(`${tier.id}: no toolchain`);
  const argv = [...tier.prefix, ...tier.argsFor(input)];
  const res = spawnSync(tier.cmd, argv, {
    cwd: tier.cwd,
    encoding: 'utf-8',
    timeout: tier.timeoutMs,
    maxBuffer: 64 * 1024 * 1024,
  });
  const where = `${tier.id} (${tier.cmd} ${argv.join(' ')})`;
  if (res.error) throw new BrokenTier(`${where} could not run: ${res.error.message}`);
  if (res.signal !== null) throw new BrokenTier(`${where} killed by ${res.signal}`);
  if (res.status === null) throw new BrokenTier(`${where}: no exit status`);
  return { status: res.status, out: (res.stdout ?? '').trim(), diag: `${res.stderr ?? ''}\n${res.stdout ?? ''}` };
}

describe('F-0164: --ir def-before-use and unique property names (all 7 tiers)', () => {
  it('the matrix names all seven IR-capable tiers', () => {
    expect(TIERS.map((t) => t.id).sort()).toEqual([...IR_TIER_IDS].sort());
  });

  it('every IR-capable tier is built (strict in CI, ">=2" locally)', () => {
    const missing = TIERS.filter((t) => t.cmd === null).map((t) => t.id);
    if (isCiEnv(process.env)) expect(missing).toEqual([]);
    expect(available.length).toBeGreaterThanOrEqual(2);
  });

  for (const fixture of GOLDEN_CONTROLS) {
    it(`all tiers still compile the ${fixture} golden to its golden bytes`, () => {
      const g = golden(fixture);
      expect(tsHex(g.ir)).toBe(g.hex);
      const input = write(`golden-${fixture}`, g.ir);
      for (const tier of available) {
        expect(compileHex(tier, input), `${tier.id} on ${fixture}`).toBe(g.hex);
      }
    });
  }

  for (const name of PROGRAM_CONTROLS) {
    it(`all tiers compile ${name} to the same bytes as TS`, () => {
      const ir = program(name);
      const hex = tsHex(ir);
      const input = write(`program-${name}`, ir);
      for (const tier of available) {
        expect(compileHex(tier, input), `${tier.id} on ${name}`).toBe(hex);
      }
    });
  }

  it('all tiers compile an add_output with no preimage key to the same bytes as TS', () => {
    const ir = PREIMAGE_VARIANT('absent');
    const hex = tsHex(ir);
    const input = write('add-output-preimage-absent', ir);
    for (const tier of available) {
      expect(compileHex(tier, input), `${tier.id} on add-output-preimage-absent`).toBe(hex);
    }
  });

  // Rust is skipped here: its loader refuses `"preimage": null` with a serde
  // type error that predates F-0164 (a string field given null). The other six
  // accept it and must agree with TS.
  it('every tier but rust compiles an add_output with preimage null to the same bytes as TS', () => {
    const ir = PREIMAGE_VARIANT(null);
    const hex = tsHex(ir);
    const input = write('add-output-preimage-null', ir);
    for (const tier of available.filter((t) => t.id !== 'rust')) {
      expect(compileHex(tier, input), `${tier.id} on add-output-preimage-null`).toBe(hex);
    }
  });

  it('all tiers still accept a method_call whose object names no binding, with the same bytes as TS', () => {
    const hex = tsHex(UNBOUND_OBJECT);
    const input = write('unbound-method-call-object', UNBOUND_OBJECT);
    for (const tier of available) {
      expect(compileHex(tier, input), `${tier.id} on unbound-method-call-object`).toBe(hex);
    }
  });

  it('all tiers still accept a bare parameter ref that no binding shadows, with the same bytes as TS', () => {
    const hex = tsHex(BARE_PARAM);
    const input = write('bare-param-unshadowed', BARE_PARAM);
    for (const tier of available) {
      expect(compileHex(tier, input), `${tier.id} on bare-param-unshadowed`).toBe(hex);
    }
  });

  for (const rt of ROUND_TRIP) {
    it(`every tier's own --emit-ir of ${rt.name} round-trips through its --ir to its source bytes, equal to TS`, () => {
      const fileName = `${rt.name}.runar.ts`;
      const srcPath = join(DIR, fileName);
      writeFileSync(srcPath, rt.src);
      const ts = compile(rt.src, { fileName, disableConstantFolding: true });
      expect(ts.success, ts.diagnostics.map((d) => d.message).join('; ')).toBe(true);
      const tsSourceHex = ts.scriptHex!.toLowerCase();
      expect(tsHex(tsIrOf(rt.src, fileName)), 'ts --ir of its own ANF').toBe(tsSourceHex);
      for (const tier of SOURCE_TIERS.filter((t) => t.id !== 'ts' && t.cmd !== null)) {
        const irTier = TIERS.find((t) => t.id === tier.id)!;
        const sourceHex = stdoutOf(tier, ['--source', srcPath, '--hex', '--disable-constant-folding']).toLowerCase();
        expect(sourceHex, `${tier.id} source bytes of ${rt.name}`).toBe(tsSourceHex);
        // Written verbatim: a JSON round trip here would round big integers.
        const irPath = join(DIR, `rt-${tier.id}-${rt.name}.ir.json`);
        writeFileSync(irPath, stdoutOf(tier, ['--source', srcPath, '--emit-ir', '--disable-constant-folding']));
        expect(compileHex(irTier, irPath), `${tier.id} --ir of its own --emit-ir of ${rt.name}`).toBe(sourceHex);
      }
    }, 600_000);
  }

  for (const c of CASES) {
    it(`ts refuses ${c.name} with the shared diagnostic`, () => {
      let message = '<accepted>';
      try {
        tsHex(c.ir);
      } catch (e) {
        message = (e as Error).message;
      }
      expect(message).toBe(c.error);
    });
  }

  for (const tier of available) {
    for (const c of CASES) {
      it(`${tier.id} refuses ${c.name} with the shared diagnostic, without crashing`, () => {
        const { status, out, diag } = runIr(tier, write(c.name, c.ir));
        expect(status, `${tier.id} accepted ${c.name} (emitted "${out.slice(0, 80)}")`).not.toBe(0);
        expect(diag).not.toMatch(/panic|Traceback|Exception in thread|stack backtrace/);
        expect(diag).toContain(c.error);
      });
    }
  }
});
