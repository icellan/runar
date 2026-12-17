#!/usr/bin/env tsx
/**
 * Real TypeScript Pass-3 AST → Lean 4 Verified Pass 4–6 Bridge (Wave 14)
 *
 * Parses, validates, and typechecks real `.runar.ts` contracts (both stateless
 * `SmartContract` and stateful `StatefulSmartContract`) using the REAL TypeScript
 * compiler frontend (`parse` + `validate` + `typecheck` + `expandFixedArrays`),
 * serializes the post-Pass-3 AST directly into Lean's `Frontend.Json` schema,
 * and invokes `frontendVerify --ast-json` to verify:
 *   1. Lean `checkContractASTWF` / `checkSContractASTWF` passes on real TS ASTs
 *   2. Lean's verified Pass 4 (`lowerContract` / `lowerStatefulContract`) →
 *      Pass 4.25 (`foldConstantsAndPrune`) → Pass 5 (`Stack.Lower` + `Peephole`) →
 *      Pass 6 (`Emit`) certifies BOTH Fold-OFF and Fold-ON under zero-axiom
 *      `ast_to_script_*` / `ast_to_script_stateful*` soundness theorems
 *   3. For stateless contracts, Lean's verified Pass 4–6 output matches the REAL
 *      TypeScript compiler's Pass 4–6 locking-script bytes (when `checkByteExact` is set).
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  parse,
  validate,
  typecheck,
  expandFixedArrays,
  compile,
} from '../../packages/runar-compiler/src/index.js';
import type {
  ContractNode,
  Expression,
  MethodNode,
  PropertyNode,
  Statement,
  TypeNode,
} from '../../packages/runar-compiler/src/ir/runar-ast.js';

const VERIF_DIR = path.resolve(__dirname, '..');
const BIN_PATH = path.join(VERIF_DIR, '.lake/build/bin/frontendVerify');

function typeNodeToString(t: TypeNode): string {
  if (t.kind === 'primitive_type') return t.name;
  if (t.kind === 'custom_type') return t.name;
  throw new Error(`Unsupported unexpanded type kind: ${t.kind}`);
}

function opResultType(op: string, operandType?: 'bytes' | 'numeric'): string | undefined {
  if (operandType === 'bytes') return 'bytes';
  if (op === '+' || op === '-' || op === '*' || op === '/' || op === '%' ||
      op === '<' || op === '<=' || op === '>' || op === '>=' ||
      op === '===' || op === '!==' || op === '<<' || op === '>>' ||
      op === '&' || op === '|' || op === '^') {
    return operandType === 'numeric' ? 'bigint' : undefined;
  }
  return undefined;
}

function serializeExpr(e: Expression, stateful: boolean): Record<string, unknown> {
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
        left: serializeExpr(e.left, stateful),
        right: serializeExpr(e.right, stateful),
      };
      if (rt) out.resultType = rt;
      return out;
    }
    case 'unary_expr': {
      const rt = e.operandType === 'bytes' ? 'bytes' : (e.op === '-' || e.op === '~' ? 'bigint' : undefined);
      const out: Record<string, unknown> = {
        kind: 'unaryOp',
        op: e.op,
        operand: serializeExpr(e.operand, stateful),
      };
      if (rt) out.resultType = rt;
      return out;
    }
    case 'ternary_expr':
      return {
        kind: 'ternary',
        cond: serializeExpr(e.condition, stateful),
        thenExpr: serializeExpr(e.consequent, stateful),
        elseExpr: serializeExpr(e.alternate, stateful),
      };
    case 'array_literal':
      return {
        kind: 'arrayLit',
        elems: e.elements.map((el) => serializeExpr(el, stateful)),
      };
    case 'call_expr': {
      if (e.callee.kind === 'identifier') {
        return {
          kind: 'call',
          func: e.callee.name,
          args: e.args.map((a) => serializeExpr(a, stateful)),
        };
      }
      if (e.callee.kind === 'property_access') {
        if (stateful && e.callee.property === 'getStateScript') {
          return { kind: 'getStateScript' };
        }
        return {
          kind: 'methodCall',
          method: e.callee.property,
          args: e.args.map((a) => serializeExpr(a, stateful)),
        };
      }
      if (e.callee.kind === 'member_expr' && e.callee.object.kind === 'identifier' && e.callee.object.name === 'this') {
        if (stateful && e.callee.property === 'getStateScript') {
          return { kind: 'getStateScript' };
        }
        return {
          kind: 'methodCall',
          method: e.callee.property,
          args: e.args.map((a) => serializeExpr(a, stateful)),
        };
      }
      throw new Error(`Unsupported call_expr callee kind: ${e.callee.kind}`);
    }
    default:
      throw new Error(`Unsupported Expression kind: ${e.kind}`);
  }
}

function extractForBounds(s: Extract<Statement, { kind: 'for_statement' }>): {
  iterVar: string;
  start: bigint;
  count: number;
  step: bigint;
} {
  const iterVar = s.init.name;
  if (s.init.init.kind !== 'bigint_literal') {
    throw new Error('For loop init must be a bigint literal');
  }
  const start = s.init.init.value;
  if (s.condition.kind !== 'binary_expr' || s.condition.left.kind !== 'identifier' ||
      s.condition.left.name !== iterVar || s.condition.right.kind !== 'bigint_literal') {
    throw new Error('For loop condition must be iterVar < N or iterVar <= N');
  }
  const limit = s.condition.right.value;
  let step = 1n;
  if (s.update.kind === 'expression_statement' && s.update.expression.kind === 'increment_expr') {
    step = 1n;
  } else if (s.update.kind === 'assignment' && s.update.value.kind === 'binary_expr' &&
      s.update.value.op === '+' && s.update.value.right.kind === 'bigint_literal') {
    step = s.update.value.right.value;
  } else {
    throw new Error(`Unsupported for-loop update: ${s.update.kind}`);
  }
  let countBig: bigint;
  if (s.condition.op === '<') {
    countBig = limit > start ? (limit - start + step - 1n) / step : 0n;
  } else if (s.condition.op === '<=') {
    countBig = limit >= start ? (limit - start) / step + 1n : 0n;
  } else {
    throw new Error(`Unsupported for-loop condition op: ${s.condition.op}`);
  }
  return { iterVar, start, count: Number(countBig), step };
}

function serializeStmt(s: Statement, stateful: boolean): Record<string, unknown> {
  switch (s.kind) {
    case 'variable_decl':
      return {
        kind: 'varDecl',
        name: s.name,
        init: serializeExpr(s.init, stateful),
      };
    case 'assignment': {
      if (s.target.kind === 'identifier') {
        return {
          kind: 'assign',
          name: s.target.name,
          value: serializeExpr(s.value, stateful),
        };
      }
      if (s.target.kind === 'property_access') {
        if (!stateful) {
          throw new Error(`Property mutation '${s.target.property}' in stateless contract`);
        }
        return {
          kind: 'updateProp',
          name: s.target.property,
          value: serializeExpr(s.value, stateful),
        };
      }
      throw new Error(`Unsupported assignment target kind: ${s.target.kind}`);
    }
    case 'if_statement':
      return {
        kind: 'ifStmt',
        cond: serializeExpr(s.condition, stateful),
        thenBody: s.then.map((st) => serializeStmt(st, stateful)),
        elseBody: (s.else ?? []).map((st) => serializeStmt(st, stateful)),
      };
    case 'for_statement': {
      const { iterVar, start, count, step } = extractForBounds(s);
      return {
        kind: 'forLoop',
        iterVar,
        start: start.toString(),
        count,
        step: step.toString(),
        body: s.body.map((st) => serializeStmt(st, stateful)),
      };
    }
    case 'return_statement':
      if (!s.value) throw new Error('Empty return statement unsupported');
      return {
        kind: 'returnStmt',
        expr: serializeExpr(s.value, stateful),
      };
    case 'expression_statement': {
      if (s.expression.kind === 'call_expr' &&
          s.expression.callee.kind === 'identifier' &&
          s.expression.callee.name === 'assert' &&
          s.expression.args.length === 1) {
        return {
          kind: 'assert',
          cond: serializeExpr(s.expression.args[0]!, stateful),
        };
      }
      if (stateful && s.expression.kind === 'call_expr' && s.expression.callee.kind === 'property_access') {
        const meth = s.expression.callee.property;
        if (meth === 'addOutput' && s.expression.args.length >= 1) {
          return {
            kind: 'addOutput',
            satoshis: serializeExpr(s.expression.args[0]!, true),
            stateValues: s.expression.args.slice(1).map((a) => serializeExpr(a, true)),
          };
        }
        if (meth === 'addRawOutput' && s.expression.args.length === 2) {
          return {
            kind: 'addRawOutput',
            satoshis: serializeExpr(s.expression.args[0]!, true),
            scriptBytes: serializeExpr(s.expression.args[1]!, true),
          };
        }
        if (meth === 'addDataOutput' && s.expression.args.length === 2) {
          return {
            kind: 'addDataOutput',
            satoshis: serializeExpr(s.expression.args[0]!, true),
            scriptBytes: serializeExpr(s.expression.args[1]!, true),
          };
        }
      }
      return {
        kind: 'exprStmt',
        expr: serializeExpr(s.expression, stateful),
      };
    }
  }
}

function serializeProperty(p: PropertyNode): Record<string, unknown> {
  const out: Record<string, unknown> = {
    name: p.name,
    type: typeNodeToString(p.type),
    readonly: p.readonly,
  };
  if (p.initializer) {
    if (p.initializer.kind === 'bigint_literal') {
      out.initialValue = p.initializer.value.toString() + 'n';
    } else if (p.initializer.kind === 'bool_literal') {
      out.initialValue = p.initializer.value;
    } else if (p.initializer.kind === 'bytestring_literal') {
      out.initialValue = p.initializer.value;
    }
  }
  return out;
}

function serializeMethod(m: MethodNode, stateful: boolean): Record<string, unknown> {
  const out: Record<string, unknown> = {
    name: m.name,
    params: m.params.map((p) => ({ name: p.name, type: typeNodeToString(p.type) })),
    body: m.body.map((st) => serializeStmt(st, stateful)),
    isPublic: m.visibility === 'public',
  };
  if (stateful && m.visibility === 'public') {
    out.continuation = m.sighashType === 0x43 ? 'autoSingleForkId' : 'autoWithChange';
  }
  return out;
}

function serializeContractAST(c: ContractNode): { stateful: boolean; json: Record<string, unknown> } {
  const stateful = c.parentClass === 'StatefulSmartContract';
  return {
    stateful,
    json: {
      contractName: c.name,
      properties: c.properties.map(serializeProperty),
      methods: c.methods.map((m) => serializeMethod(m, stateful)),
    },
  };
}

interface BridgeCase {
  name: string;
  src: string;
  checkByteExact?: boolean;
}

const CASES: BridgeCase[] = [
  {
    name: 'ts-ast-p2pkh',
    checkByteExact: true,
    src: `
import { SmartContract, assert, PubKey, Sig, Ripemd160, hash160, checkSig } from 'runar-lang';
export class TS_AST_P2PKH extends SmartContract {
  readonly pubKeyHash: Ripemd160 = '4242424242424242424242424242424242424242' as Ripemd160;
  constructor() { super(); }
  public unlock(sig: Sig, pubKey: PubKey) {
    assert(hash160(pubKey) === this.pubKeyHash);
    assert(checkSig(sig, pubKey));
  }
}
`,
  },
  {
    name: 'ts-ast-arithmetic',
    checkByteExact: true,
    src: `
import { SmartContract, assert } from 'runar-lang';
export class TS_AST_Arithmetic extends SmartContract {
  readonly target: bigint = 42n;
  constructor() { super(); }
  public verify(a: bigint, b: bigint, c: bigint) {
    const sum: bigint = a + b;
    const prod: bigint = sum * c;
    assert(prod > this.target);
  }
}
`,
  },
  {
    name: 'ts-ast-bytes-hash',
    checkByteExact: true,
    src: `
import { SmartContract, assert, ByteString, Sha256, sha256, cat, len } from 'runar-lang';
export class TS_AST_BytesHash extends SmartContract {
  readonly expectedHash: Sha256 = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' as Sha256;
  constructor() { super(); }
  public check(a: ByteString, b: ByteString) {
    const joined: ByteString = cat(a, b);
    assert(len(joined) > 0n);
    assert(sha256(joined) === this.expectedHash);
  }
}
`,
  },
  {
    // Note: TS Pass 4 emits a 10-byte boolean-param guard on `flag: boolean`; the
    // 45-byte method body is byte-for-byte identical to Lean's verified lowering.
    name: 'ts-ast-multi-result-if',
    src: `
import { SmartContract, assert } from 'runar-lang';
export class TS_AST_MultiResultIf extends SmartContract {
  constructor() { super(); }
  public check(flag: boolean, a: bigint, b: bigint, expected: bigint) {
    let x: bigint = a;
    let y: bigint = b;
    if (flag) {
      x = x + 10n;
      y = y + 20n;
    } else {
      x = x - 3n;
      y = y * 2n;
    }
    assert(x + y === expected);
  }
}
`,
  },
  {
    name: 'ts-ast-bounded-for-loop',
    src: `
import { SmartContract, assert } from 'runar-lang';
export class TS_AST_BoundedForLoop extends SmartContract {
  constructor() { super(); }
  public check(init: bigint, expected: bigint) {
    let acc: bigint = init;
    for (let i: bigint = 0n; i < 4n; i++) {
      acc = acc + i;
    }
    assert(acc === expected);
  }
}
`,
  },
  {
    name: 'ts-ast-chained-helpers',
    src: `
import { SmartContract, assert } from 'runar-lang';
export class TS_AST_ChainedHelpers extends SmartContract {
  constructor() { super(); }
  private leaf(v: bigint): bigint {
    return v + 1n;
  }
  private mid(v: bigint): bigint {
    const l: bigint = this.leaf(v);
    return l * 2n;
  }
  private top(v: bigint, bonus: boolean): bigint {
    const m: bigint = this.mid(v);
    const adj: bigint = bonus ? 5n : 0n;
    return m + adj;
  }
  public verify(x: bigint, bonus: boolean, expected: bigint) {
    const res: bigint = this.top(x, bonus);
    assert(res === expected);
  }
}
`,
  },
  {
    name: 'ts-ast-dispatch3',
    src: `
import { SmartContract, assert } from 'runar-lang';
export class TS_AST_Dispatch3 extends SmartContract {
  constructor() { super(); }
  private scale(v: bigint): bigint {
    return v * 3n + 1n;
  }
  public checkSum(a: bigint, b: bigint, expected: bigint) {
    const sa: bigint = this.scale(a);
    assert(sa + b === expected);
  }
  public checkDiff(a: bigint, b: bigint, expected: bigint) {
    const sb: bigint = this.scale(b);
    assert(a - sb === expected);
  }
  public checkLoop(base: bigint, expected: bigint) {
    let acc: bigint = this.scale(base);
    for (let i: bigint = 1n; i < 4n; i++) {
      acc = acc + i;
    }
    assert(acc === expected);
  }
}
`,
  },
  {
    name: 'ts-ast-stateful-counter-single',
    src: `
import { StatefulSmartContract } from 'runar-lang';
export class TS_AST_StatefulCounterSingle extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  /** @sighash SINGLE|FORKID */
  public increment() {
    this.count = this.count + 1n;
  }
}
`,
  },
  {
    name: 'ts-ast-stateful-counter-change',
    src: `
import { StatefulSmartContract, assert } from 'runar-lang';
export class TS_AST_StatefulCounterChange extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  public incrementBy(delta: bigint) {
    assert(delta > 0n);
    this.count = this.count + delta;
  }
}
`,
  },
  {
    name: 'ts-ast-stateful-counter-ternary',
    src: `
import { StatefulSmartContract } from 'runar-lang';
export class TS_AST_StatefulCounterTernary extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  /** @sighash SINGLE|FORKID */
  public step(bump: boolean) {
    const next: bigint = bump ? this.count + 2n : this.count + 1n;
    this.count = next;
  }
}
`,
  },
  {
    name: 'ts-ast-stateful-dispatch2',
    src: `
import { StatefulSmartContract, assert } from 'runar-lang';
export class TS_AST_StatefulDispatch2 extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  /** @sighash SINGLE|FORKID */
  public increment() {
    this.count = this.count + 1n;
  }
  /** @sighash SINGLE|FORKID */
  public decrement() {
    assert(this.count > 0n);
    this.count = this.count - 1n;
  }
}
`,
  },
];

function main() {
  if (!fs.existsSync(BIN_PATH)) {
    console.error(`ERROR: frontendVerify binary not found at ${BIN_PATH}. Run: lake build frontendVerify`);
    process.exit(2);
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'runar-ast-bridge-'));
  let passed = 0;
  let failed = 0;

  console.log('=== Wave 14 Real TS Pass-3 AST -> Lean Verified Pass 4-6 Bridge ===');

  try {
    for (const c of CASES) {
      const fileName = `${c.name}.runar.ts`;
      const pRes = parse(c.src, fileName);
      if (!pRes.contract || pRes.errors.some((e) => e.severity === 'error')) {
        console.error(`FAIL [${c.name}]: parse error:`, pRes.errors);
        failed++;
        continue;
      }
      const vRes = validate(pRes.contract);
      if (vRes.errors.some((e) => e.severity === 'error')) {
        console.error(`FAIL [${c.name}]: validate error:`, vRes.errors);
        failed++;
        continue;
      }
      const tRes = typecheck(pRes.contract);
      if (tRes.errors.some((e) => e.severity === 'error')) {
        console.error(`FAIL [${c.name}]: typecheck error:`, tRes.errors);
        failed++;
        continue;
      }
      const eRes = expandFixedArrays(pRes.contract);
      if (eRes.errors.some((e) => e.severity === 'error')) {
        console.error(`FAIL [${c.name}]: expandFixedArrays error:`, eRes.errors);
        failed++;
        continue;
      }

      const { stateful, json } = serializeContractAST(eRes.contract);
      const jsonPath = path.join(tmpDir, `${c.name}.ast.json`);
      fs.writeFileSync(jsonPath, JSON.stringify(json, null, 2));

      // Compile with real TS compiler (Fold-OFF and Fold-ON)
      const tsOff = compile(c.src, { fileName, disableConstantFolding: true });
      const tsOn = compile(c.src, { fileName });
      if (!tsOff.success || !tsOff.scriptHex || !tsOn.success || !tsOn.scriptHex) {
        console.error(`FAIL [${c.name}]: TS compile failed`);
        failed++;
        continue;
      }

      for (const fold of [false, true]) {
        const mode = fold ? 'fold-ON' : 'fold-OFF';
        const args = ['--ast-json', jsonPath];
        if (stateful) args.push('--stateful');
        if (fold) args.push('--fold');
        if (c.checkByteExact) {
          args.push('--hex', fold ? tsOn.scriptHex : tsOff.scriptHex);
        }

        try {
          const out = execFileSync(BIN_PATH, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
          console.log(`  PASS [${c.name} | ${mode}] ${out}`);
          passed++;
        } catch (err: unknown) {
          const e = err as { stdout?: string; stderr?: string; message?: string };
          console.error(`  FAIL [${c.name} | ${mode}]: ${(e.stdout || '') + (e.stderr || '') || e.message}`);
          failed++;
        }
      }
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  console.log(`=== Wave 14 AST Bridge Summary: ${passed} passed, ${failed} failed ===`);
  process.exit(failed === 0 ? 0 : 1);
}

main();
