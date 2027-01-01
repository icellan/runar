#!/usr/bin/env tsx
/**
 * Wave 17: Pass-3 AST → Pass-6 Script Differential Fuzzer (`lean-ast-fuzz.ts`)
 *
 * Bridges fast-check random `.runar.ts` contract generation, the REAL TypeScript
 * compiler Passes 1–6, and Lean 4's zero-axiom verified Pass 4–6 pipeline
 * (`frontendVerify --ast-json [--fold] --hex <tsHex>`):
 *
 *   1. Generates N deterministic random valid `.runar.ts` contracts (single-method,
 *      2-method dispatch, arithmetic, ternaries, if/else with local merges,
 *      bounded for loops, private helpers).
 *   2. Runs REAL TS Pass 1–3 (`parse` + `validate` + `typecheck` + `expandFixedArrays`).
 *   3. Compiles each contract with the REAL TS compiler (Fold-OFF and Fold-ON).
 *   4. Serializes the post-Pass-3 AST to Lean's `Frontend.Json` schema and checks
 *      BOTH zero-axiom `ast_to_script_*` certification AND byte-exact parity
 *      against the real TS compiler's locking script!
 *
 * Unlike `lean-verify-differential.ts` (which starts at ANF IR / Pass 5),
 * this fuzzer validates **Pass 4 (`04-anf-lower.ts`)** directly!
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  parse,
  validate,
  typecheck,
  expandFixedArrays,
  compile,
} from '../../packages/runar-compiler/src/index.js';
import {
  injectContinuationBinding,
  TWIN_BINDING_FIELD,
} from '../../packages/runar-compiler/src/passes/continuation-binding.js';
import type {
  ContractNode,
  Expression,
  MethodNode,
  PropertyNode,
  Statement,
  TypeNode,
} from '../../packages/runar-compiler/src/ir/runar-ast.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const VERIF_DIR = path.resolve(__dirname, '../../runar-verification');
const BIN_PATH = path.join(VERIF_DIR, '.lake/build/bin/frontendVerify');

interface CliOpts {
  seed: number;
  num: number;
}

function parseArgs(argv: string[]): CliOpts {
  let seed = 171717;
  let num = 25;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === '--seed' && argv[i + 1]) seed = parseInt(argv[++i]!, 10);
    else if (a === '--num' && argv[i + 1]) num = parseInt(argv[++i]!, 10);
  }
  return { seed, num };
}

function typeNodeToString(t: TypeNode): string {
  if (t.kind === 'primitive_type') return t.name;
  if (t.kind === 'custom_type') return t.name;
  throw new Error(`Unsupported type kind: ${t.kind}`);
}

function opResultType(op: string, operandType?: 'bytes' | 'numeric'): string | undefined {
  if (operandType === 'bytes') return 'bytes';
  if (
    op === '+' || op === '-' || op === '*' || op === '/' || op === '%' ||
    op === '<' || op === '<=' || op === '>' || op === '>=' ||
    op === '===' || op === '!==' || op === '<<' || op === '>>' ||
    op === '&' || op === '|' || op === '^'
  ) {
    return operandType === 'numeric' ? 'bigint' : undefined;
  }
  return undefined;
}

function serializeExpr(e: Expression): Record<string, unknown> {
  switch (e.kind) {
    case 'bigint_literal':
      return { kind: 'intLit', value: e.value.toString() };
    case 'bool_literal':
      return { kind: 'boolLit', value: e.value };
    case 'bytestring_literal':
      return { kind: 'bytesLit', value: e.value };
    case 'identifier':
      return { kind: 'var', name: e.name };
    case 'property_access':
      return { kind: 'prop', name: e.property };
    case 'binary_expr': {
      const rt = opResultType(e.op, e.operandType);
      const out: Record<string, unknown> = {
        kind: 'binOp',
        op: e.op,
        left: serializeExpr(e.left),
        right: serializeExpr(e.right),
      };
      if (rt) out.resultType = rt;
      return out;
    }
    case 'unary_expr': {
      if (e.op === '-' && e.operand.kind === 'bigint_literal') {
        return { kind: 'intLit', value: (-e.operand.value).toString() };
      }
      const rt = e.operandType === 'bytes' ? 'bytes' : (e.op === '-' || e.op === '~' ? 'bigint' : undefined);
      const out: Record<string, unknown> = {
        kind: 'unaryOp',
        op: e.op,
        operand: serializeExpr(e.operand),
      };
      if (rt) out.resultType = rt;
      return out;
    }
    case 'ternary_expr':
      return {
        kind: 'ternary',
        cond: serializeExpr(e.condition),
        thenExpr: serializeExpr(e.consequent),
        elseExpr: serializeExpr(e.alternate),
      };
    case 'array_literal':
      return { kind: 'arrayLit', elems: e.elements.map(serializeExpr) };
    case 'call_expr': {
      if (e.callee.kind === 'identifier') {
        return { kind: 'call', func: e.callee.name, args: e.args.map(serializeExpr) };
      }
      if (e.callee.kind === 'property_access') {
        return { kind: 'methodCall', method: e.callee.property, args: e.args.map(serializeExpr) };
      }
      throw new Error(`Unsupported callee kind: ${e.callee.kind}`);
    }
    default:
      throw new Error(`Unsupported expr kind: ${e.kind}`);
  }
}

function serializeStmt(s: Statement, stateful: boolean): Record<string, unknown> {
  switch (s.kind) {
    case 'variable_decl':
      return { kind: 'varDecl', name: s.name, init: serializeExpr(s.init) };
    case 'assignment':
      if (s.target.kind === 'identifier') {
        return { kind: 'assign', name: s.target.name, value: serializeExpr(s.value) };
      }
      if (s.target.kind === 'property_access' && stateful) {
        return { kind: 'updateProp', name: s.target.property, value: serializeExpr(s.value) };
      }
      throw new Error(`Unsupported assignment target: ${s.target.kind}`);
    case 'if_statement':
      return {
        kind: 'ifStmt',
        cond: serializeExpr(s.condition),
        thenBody: s.then.map((st) => serializeStmt(st, stateful)),
        elseBody: (s.else ?? []).map((st) => serializeStmt(st, stateful)),
      };
    case 'for_statement': {
      const iterVar = s.init.name;
      const start = s.init.init.kind === 'bigint_literal' ? s.init.init.value : 0n;
      const cond = s.condition;
      if (cond.kind !== 'binary_expr' || cond.right.kind !== 'bigint_literal') {
        throw new Error('Unsupported for loop condition');
      }
      const limit = cond.right.value;
      const count = cond.op === '<' ? Number(limit - start) : Number(limit - start + 1n);
      return {
        kind: 'forLoop',
        iterVar,
        start: start.toString(),
        count,
        step: '1',
        body: s.body.map((st) => serializeStmt(st, stateful)),
      };
    }
    case 'return_statement':
      if (!s.value) throw new Error('Empty return');
      return { kind: 'returnStmt', expr: serializeExpr(s.value) };
    case 'expression_statement':
      if (
        s.expression.kind === 'call_expr' &&
        s.expression.callee.kind === 'identifier' &&
        s.expression.callee.name === 'assert' &&
        s.expression.args.length === 1
      ) {
        return { kind: 'assert', cond: serializeExpr(s.expression.args[0]!) };
      }
      return { kind: 'exprStmt', expr: serializeExpr(s.expression) };
  }
}

function serializeContractAST(c: ContractNode): { stateful: boolean; json: Record<string, unknown> } {
  const stateful = c.parentClass === 'StatefulSmartContract';
  const bindsOutpoint = stateful && c.properties.some((p) => p.name === TWIN_BINDING_FIELD);
  const serializeProp = (p: PropertyNode) => {
    const out: Record<string, unknown> = {
      name: p.name,
      type: typeNodeToString(p.type),
      readonly: p.readonly,
    };
    if (p.initializer?.kind === 'bigint_literal') out.initialValue = p.initializer.value.toString() + 'n';
    else if (p.initializer?.kind === 'bool_literal') out.initialValue = p.initializer.value;
    else if (p.initializer?.kind === 'bytestring_literal') out.initialValue = p.initializer.value;
    return out;
  };
  const serializeMeth = (m: MethodNode) => {
    const out: Record<string, unknown> = {
      name: m.name,
      params: m.params.map((p) => ({ name: p.name, type: typeNodeToString(p.type) })),
      body: m.body.map((st) => serializeStmt(st, stateful)),
      isPublic: m.visibility === 'public',
    };
    if (stateful && m.visibility === 'public') {
      out.continuation = m.sighashType === 0x43 ? 'autoSingleForkId' : 'autoWithChange';
      if (bindsOutpoint) out.hasReplayGuard = true;
    }
    return out;
  };
  return {
    stateful,
    json: {
      contractName: c.name,
      properties: c.properties.map(serializeProp),
      methods: c.methods.map(serializeMeth),
    },
  };
}

/** Deterministic PRNG (mulberry32) so the AST fuzzer needs zero extra deps. */
function makeRng(seed: number) {
  let state = seed >>> 0;
  const next = () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const int = (min: number, max: number) => Math.floor(next() * (max - min + 1)) + min;
  const nonZeroInt = (min: number, max: number) => {
    let v = int(min, max);
    if (v === 0) v = 1;
    return v;
  };
  const pick = <T,>(arr: readonly T[]): T => arr[int(0, arr.length - 1)]!;
  return { int, nonZeroInt, pick };
}

/** Generate diverse valid `.runar.ts` contracts exercising Pass 4 features. */
function generateContracts(seed: number, num: number): Array<{ kind: string; src: string }> {
  const rng = makeRng(seed);
  const binOps = ['+', '-', '*'] as const;
  const cmpOps = ['===', '!==', '>', '>=', '<', '<='] as const;
  const divOps = ['/', '%'] as const;
  const out: Array<{ kind: string; src: string }> = [];

  for (let i = 0; i < num; i++) {
    const shape = i % 9;
    if (shape === 0) {
      const k1 = rng.int(1, 50);
      const k2 = rng.int(1, 50);
      const k3 = rng.int(1, 20);
      const op1 = rng.pick(binOps);
      const op2 = rng.pick(binOps);
      const divOp = rng.pick(divOps);
      const cmp = rng.pick(cmpOps);
      out.push({
        kind: 'arith-ternary',
        src: `
import { SmartContract, assert } from 'runar-lang';
export class FuzzArith extends SmartContract {
  readonly base: bigint;
  constructor(base: bigint) { super(base); this.base = base; }
  public check(a: bigint, b: bigint, sel: bigint, target: bigint) {
    const v1: bigint = (a ${op1} ${k1}n) ${op2} this.base;
    const v2: bigint = (b ${divOp} ${k3}n) + ${k2}n;
    const picked: bigint = sel > 0n ? v1 : v2;
    assert(picked ${cmp} target);
  }
}
`,
      });
    } else if (shape === 1) {
      const c1 = rng.int(1, 50);
      const c2 = rng.int(1, 50);
      const c3 = rng.int(1, 50);
      const c4 = rng.int(1, 50);
      const op1 = rng.pick(binOps);
      const op2 = rng.pick(binOps);
      out.push({
        kind: 'if-merge2',
        src: `
import { SmartContract, assert } from 'runar-lang';
export class FuzzIfMerge extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public check(x: bigint, y: bigint, expected: bigint) {
    let a: bigint = x + ${c1}n;
    let b: bigint = y + ${c2}n;
    if (x > y) {
      a = a ${op1} this.k;
      b = b + ${c3}n;
    } else {
      a = a + ${c4}n;
      b = b ${op2} this.k;
    }
    assert(a + b === expected);
  }
}
`,
      });
    } else if (shape === 2) {
      const iters = rng.int(1, 5);
      const bias = rng.int(1, 50);
      const op = rng.pick(['+', '-'] as const);
      out.push({
        kind: 'for-loop',
        src: `
import { SmartContract, assert } from 'runar-lang';
export class FuzzLoop extends SmartContract {
  readonly factor: bigint;
  constructor(factor: bigint) { super(factor); this.factor = factor; }
  public run(init: bigint, expected: bigint) {
    let acc: bigint = init;
    for (let i: bigint = 0n; i < ${iters}n; i++) {
      acc = acc ${op} (i * this.factor + ${bias}n);
    }
    assert(acc === expected);
  }
}
`,
      });
    } else if (shape === 3) {
      const m1 = rng.int(1, 20);
      const a1 = rng.int(1, 50);
      const a2 = rng.int(1, 50);
      const op = rng.pick(binOps);
      out.push({
        kind: 'dispatch-multi',
        src: `
import { SmartContract, assert } from 'runar-lang';
export class FuzzDispatch extends SmartContract {
  readonly salt: bigint;
  constructor(salt: bigint) { super(salt); this.salt = salt; }
  public pathA(x: bigint, expected: bigint) {
    const mid: bigint = x * ${m1}n + ${a1}n;
    const out: bigint = (mid ${op} this.salt) + ${a2}n;
    assert(out === expected);
  }
  public pathB(x: bigint, y: bigint, expected: bigint) {
    const out: bigint = (x * ${m1}n + ${a1}n) + y;
    assert(out === expected);
  }
}
`,
      });
    } else if (shape === 4) {
      const stepA = rng.int(1, 25);
      const stepB = rng.int(1, 25);
      const minFloor = rng.int(0, 10);
      const op = rng.pick(['+', '-'] as const);
      out.push({
        kind: 'stateful-branch',
        src: `
import { StatefulSmartContract, assert } from 'runar-lang';
export class FuzzStateful extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  public update(delta: bigint, mode: bigint) {
    assert(delta > ${minFloor}n);
    const adj: bigint = mode > 0n ? delta + ${stepA}n : delta + ${stepB}n;
    this.count = this.count ${op} adj;
  }
}
`,
      });
    } else if (shape === 5) {
      // Wave 26: single-variable if/else merge (exercises reassigned.length == 1 && !else.isEmpty)
      const c1 = rng.int(1, 40);
      const c2 = rng.int(1, 40);
      const c3 = rng.int(1, 40);
      const op1 = rng.pick(binOps);
      const op2 = rng.pick(binOps);
      out.push({
        kind: 'if-merge1-single',
        src: `
import { SmartContract, assert } from 'runar-lang';
export class FuzzIfSingle extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public check(x: bigint, y: bigint, expected: bigint) {
    let acc: bigint = x + ${c1}n;
    if (x > y) {
      acc = (acc ${op1} this.k) + ${c2}n;
    } else {
      acc = (acc ${op2} y) + ${c3}n;
    }
    assert(acc === expected);
  }
}
`,
      });
    } else if (shape === 6) {
      // Wave 26: 2-method stateful dispatch with @sighash SINGLE|FORKID
      const d1 = rng.int(1, 20);
      const d2 = rng.int(1, 20);
      const floor = rng.int(0, 15);
      out.push({
        kind: 'stateful-dispatch',
        src: `
import { StatefulSmartContract, assert } from 'runar-lang';
export class FuzzStatefulDispatch extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  /** @sighash SINGLE|FORKID */
  public bump(n: bigint) {
    assert(n > ${floor}n);
    this.count = this.count + n + ${d1}n;
  }
  /** @sighash SINGLE|FORKID */
  public step(flag: boolean) {
    let delta: bigint = ${d1}n;
    if (flag) {
      delta = delta + ${d2}n;
    } else {
      delta = delta + 1n;
    }
    this.count = this.count + delta;
  }
}
`,
      });
    } else if (shape === 7) {
      // Wave 28: multi-method dispatch calling a shared private helper with 2 args (exercises arg-before-thisRef lowering)
      const k1 = rng.int(2, 9);
      const k2 = rng.int(1, 25);
      const k3 = rng.int(1, 30);
      const op = rng.pick(['+', '-'] as const);
      out.push({
        kind: 'multi-method-helper',
        src: `
import { SmartContract, assert } from 'runar-lang';
export class FuzzMultiHelper extends SmartContract {
  readonly bound: bigint;
  constructor(bound: bigint) { super(bound); this.bound = bound; }
  private combine(a: bigint, b: bigint): bigint {
    return a * ${k1}n ${op} b + ${k2}n;
  }
  public checkA(x: bigint, y: bigint, expected: bigint) {
    const r: bigint = this.combine(x, y);
    assert(r > this.bound);
    assert(r === expected);
  }
  public checkB(z: bigint, expected: bigint) {
    const r: bigint = this.combine(z, ${k3}n);
    assert(r === expected);
  }
}
`,
      });
    } else {
      // Wave 28: outer if-without-else containing inner if/else merging 2 outer locals (exercises empty-else multi-var merge)
      const c1 = rng.int(1, 20);
      const c2 = rng.int(1, 20);
      const c3 = rng.int(1, 20);
      out.push({
        kind: 'if-no-else-nested-merge',
        src: `
import { SmartContract, assert } from 'runar-lang';
export class FuzzNoElseNested extends SmartContract {
  readonly base: bigint;
  constructor(base: bigint) { super(base); this.base = base; }
  public check(outer: bigint, inner: bigint, x: bigint, expected: bigint) {
    let a: bigint = x + ${c1}n;
    let b: bigint = this.base;
    if (outer > 0n) {
      if (inner > 0n) {
        a = a + ${c2}n;
      } else {
        b = b + ${c3}n;
      }
    }
    assert(a + b === expected);
  }
}
`,
      });
    }
  }
  return out;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (!fs.existsSync(BIN_PATH)) {
    console.error(`Missing Lean binary: ${BIN_PATH}. Build with: cd runar-verification && lake build frontendVerify`);
    process.exit(2);
  }

  const sampled = generateContracts(opts.seed, opts.num);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'runar-ast-fuzz-'));
  let passed = 0;
  let failed = 0;
  const byKind = new Map<string, number>();

  try {
    for (let idx = 0; idx < sampled.length; idx++) {
      const item = sampled[idx]!;
      const name = `ast_fuzz_${opts.seed}_${idx}_${item.kind}`;
      const fileName = `${name}.runar.ts`;

      const pRes = parse(item.src, fileName);
      if (!pRes.contract || pRes.errors.some((e) => e.severity === 'error')) {
        console.error(`FAIL [${name}]: parse error`, pRes.errors);
        failed++;
        continue;
      }
      const vRes = validate(pRes.contract);
      const tRes = typecheck(pRes.contract);
      const eRes = expandFixedArrays(injectContinuationBinding(pRes.contract));
      if (
        vRes.errors.some((e) => e.severity === 'error') ||
        tRes.errors.some((e) => e.severity === 'error') ||
        eRes.errors.some((e) => e.severity === 'error')
      ) {
        console.error(`FAIL [${name}]: frontend validation/typecheck error`);
        failed++;
        continue;
      }

      const tsOff = compile(item.src, { fileName, disableConstantFolding: true });
      const tsOn = compile(item.src, { fileName });
      if (!tsOff.success || !tsOff.scriptHex || !tsOn.success || !tsOn.scriptHex) {
        console.error(`FAIL [${name}]: TS compile failed`);
        failed++;
        continue;
      }

      const { stateful, json } = serializeContractAST(eRes.contract);
      const astJsonPath = path.join(tmpDir, `${name}.ast.json`);
      fs.writeFileSync(astJsonPath, JSON.stringify(json), 'utf8');

      for (const fold of [false, true]) {
        const hex = fold ? tsOn.scriptHex : tsOff.scriptHex;
        const args = ['--ast-json', astJsonPath, '--hex', hex];
        if (stateful) args.push('--stateful');
        if (fold) args.push('--fold');
        try {
          execFileSync(BIN_PATH, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
          passed++;
          byKind.set(item.kind, (byKind.get(item.kind) ?? 0) + 1);
        } catch (err: any) {
          const msg = (err.stdout?.toString?.() ?? '') + (err.stderr?.toString?.() ?? '');
          console.error(`FAIL [${name} | fold=${fold}]: ${msg.trim()}`);
          failed++;
        }
      }
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  console.log(
    `[fuzz-verify-ast] seed=${opts.seed} contracts=${sampled.length} checks=${passed}/${passed + failed} ` +
      `failed=${failed} (both fold-OFF & fold-ON, byte-exact + zero-axiom certified)`,
  );
  for (const [k, v] of [...byKind.entries()].sort()) {
    console.log(`  ${k}: ${v} checks`);
  }
  process.exit(failed === 0 ? 0 : 1);
}

main();
