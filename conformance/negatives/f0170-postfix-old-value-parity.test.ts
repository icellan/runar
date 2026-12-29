import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { LockingScript, Spend, Transaction, UnlockingScript } from '@bsv/sdk';
import { compile } from 'runar-compiler';
import { RunarContract, MockProvider, LocalSigner, buildP2PKHScript } from 'runar-sdk';
import {
  testKey,
  validateContractInput,
} from '../../packages/runar-testing/src/oracle/real-crypto-execution.js';
import { encodeScriptNumber, bytesToHex } from '../../packages/runar-testing/src/vm/utils.js';
import { Tier, buildSourceTiers, compileHex, judge } from './tier-harness.js';
import { isCiEnv } from '../env.js';

/**
 * F-0170 — postfix `x++` / `x--` on a local, in expression position, yielded
 * the NEW value.
 *
 * Pass 04 lowered `x++` as `t = x + 1; x = @ref:t` and returned the operand's
 * ref as the expression's value. For a local that ref is the local's own NAME,
 * and the rebind just made that name mean the incremented value, so
 * `const y = x++` gave y = x + 1, and `this.arr[i++]` read arr[i + 1]. All
 * seven tiers emitted the same wrong bytes.
 *
 * The fix (pass 04, all seven tiers): when a postfix operand's ref IS the name
 * the increment rebinds, the old value is first copied to a fresh temp
 * (`t = @ref:x`, emitted straight after the operand) and that temp is the
 * expression's value. A postfix `x++;` used as a statement has no value, so it
 * is lowered exactly as before (as the prefix form, which emits the same
 * bindings). A parameter or a property operand already lowered to a fresh
 * `load_param` / `load_prop` temp, which the rebind does not touch, so those
 * keep their bytes.
 *
 * The same mechanism also broke an EARLIER SIBLING read of the local: in
 * `x + x++` the left operand is the bare name `x`, consumed only when the `+`
 * is emitted, after the right operand has rebound `x`, so it read the new
 * value (`x += x++`, `x === x++`, `max(x, x++)`, `this.h(x, x++)`, and the
 * prefix twins `x + ++x`, `x += ++x`). Every tier now REFUSES such an
 * expression with one shared diagnostic (`REFUSED` below): a bare local
 * operand / argument / element whose later sibling `++`/`--`es the same
 * local. A read after the update in evaluation order (`x++ + x`), a read
 * already consumed into a temp (`x * 2n + x++`) and a parameter read
 * (`p + p++`, a fresh load_param) are correct and still compile.
 *
 * Oracle: `@bsv/sdk` Spend. Stateless shapes are spent directly; stateful
 * shapes are deployed and called through `RunarContract` with a real signer,
 * and the verdict for each candidate `want` is read from the SCRIPT by
 * rewriting the `want` push (the sighash does not cover it). The expected
 * value comes from an INDEPENDENT source evaluator: each `spec` below is the
 * contract body transcribed into plain JavaScript, whose `++` / `--` have the
 * real postfix semantics (bigint operands).
 *
 * What this proves: per shape, fold ON and fold OFF, the TS reference's script
 * accepts exactly the JavaScript evaluator's value and rejects the others
 * (among them the pre-fix new-value result); every other available tier emits
 * the TS reference's bytes and canonical ANF; the `.runar.java` surface (which
 * has postfix in expression position) gives the same bytes as its `.runar.ts`
 * twin in every tier; every tier that ACCEPTS the `.runar.sol` / `.runar.move`
 * spelling emits the `.runar.ts` twin's bytes (those two surfaces are not
 * accepted by every tier — a separate frontend-parity gap, not this item); the
 * controls (statement-form postfix, prefix, parameter and property operands)
 * keep HEAD's bytes and ANF; every `REFUSED` shape is refused by every
 * available tier, fold ON and OFF, with the shared diagnostic text.
 *
 * What it does NOT prove: execution of the six other tiers' bytes beyond their
 * byte equality with the executed TS bytes; source formats whose grammar has
 * no postfix in expression position (`.runar.go`, `.runar.rs`, `.runar.py`,
 * `.runar.zig`, `.runar.rb`), which cannot express the defect; shapes not
 * listed below.
 */

const A = [2n, 0n, 1n];
/** Source semantics of a runtime FixedArray read: out of range reads the last slot. */
const rd = (i: bigint): bigint => (i >= 0n && i < BigInt(A.length - 1) ? A[Number(i)]! : A[A.length - 1]!);
const mx = (a: bigint, b: bigint): bigint => (a > b ? a : b);

const stateless = (name: string, body: string, members = '') =>
  `import { SmartContract, assert, max } from 'runar-lang';
import type { FixedArray } from 'runar-lang';
class ${name} extends SmartContract {
  readonly arr: FixedArray<bigint, 3> = [2n, 0n, 1n];
  constructor() { super(); }
${members}
  public m(p: bigint, c: bigint, want: bigint) {
${body}
  }
}
`;

interface StatelessShape {
  name: string;
  src: string;
  /** The contract body, evaluated by JavaScript (real postfix semantics). */
  spec: (p: bigint, c: bigint) => bigint;
  /** A control: not the bug shape; its bytes and ANF are pinned to HEAD. */
  control?: boolean;
}

/* eslint-disable prefer-const */
const STATELESS: StatelessShape[] = [
  {
    name: 'PostIncDecl',
    src: stateless('PostIncDecl', `    let x = p;
    const y = x++;
    assert(y * 100n + x === want);`),
    spec: (p) => { let x = p; const y = x++; return y * 100n + x; },
  },
  {
    name: 'PostDecDecl',
    src: stateless('PostDecDecl', `    let x = p;
    const y = x--;
    assert(y * 100n + x === want);`),
    spec: (p) => { let x = p; const y = x--; return y * 100n + x; },
  },
  {
    // A constant initializer: the folder sees the alias chain.
    name: 'PostConstInit',
    src: stateless('PostConstInit', `    let x = 5n;
    const y = x++;
    assert(y * 100n + x + p === want);`),
    spec: (p) => { let x = 5n; const y = x++; return y * 100n + x + p; },
  },
  {
    name: 'PostAssignRhs',
    src: stateless('PostAssignRhs', `    let x = p;
    let y = 0n;
    y = x--;
    assert(y * 100n + x === want);`),
    spec: (p) => { let x = p; let y = 0n; y = x--; return y * 100n + x; },
  },
  {
    // A call argument.
    name: 'PostInArg',
    src: stateless('PostInArg', `    let x = p;
    assert(max(x++, c) * 100n + x === want);`),
    spec: (p, c) => { let x = p; return mx(x++, c) * 100n + x; },
  },
  {
    // Both operands of one binary expression, evaluated left to right.
    name: 'PostBinOperands',
    src: stateless('PostBinOperands', `    let x = p;
    const y = x++ * 10n + x++;
    assert(y * 100n + x === want);`),
    spec: (p) => { let x = p; const y = x++ * 10n + x++; return y * 100n + x; },
  },
  {
    // An if condition.
    name: 'PostInCond',
    src: stateless('PostInCond', `    let x = p;
    let r = 0n;
    if (x++ === p) { r = 1n; }
    assert(r * 1000n + x === want);`),
    spec: (p) => { let x = p; let r = 0n; if (x++ === p) { r = 1n; } return r * 1000n + x; },
  },
  {
    // An outer local, read and bumped in a loop body.
    name: 'PostInLoop',
    src: stateless('PostInLoop', `    let x = p;
    let s = 0n;
    for (let i = 0n; i < 3n; i++) { s = s + x++; }
    assert(s * 100n + x === want);`),
    spec: (p) => { let x = p; let s = 0n; for (let i = 0n; i < 3n; i++) { s = s + x++; } return s * 100n + x; },
  },
  {
    // An outer local, bumped in one arm of an if.
    name: 'PostInArm',
    src: stateless('PostInArm', `    let x = p;
    let y = 0n;
    if (c > 0n) { y = x--; } else { y = x + 50n; }
    assert(y * 100n + x === want);`),
    spec: (p, c) => { let x = p; let y = 0n; if (c > 0n) { y = x--; } else { y = x + 50n; } return y * 100n + x; },
  },
  {
    // A declaration inside an arm.
    name: 'PostDeclInArm',
    src: stateless('PostDeclInArm', `    let x = p;
    if (c > 0n) { const y = x++; assert(y * 100n + x === want); } else { assert(x === want); }`),
    spec: (p, c) => { let x = p; if (c > 0n) { const y = x++; return y * 100n + x; } return x; },
  },
  {
    // A local rebound in both arms of an if, then bumped in expression position.
    name: 'PostAfterMerge',
    src: stateless('PostAfterMerge', `    let x = p;
    if (c > 0n) { x = x + 10n; } else { x = x + 20n; }
    const y = x--;
    assert(y * 100n + x === want);`),
    spec: (p, c) => { let x = p; if (c > 0n) { x = x + 10n; } else { x = x + 20n; } const y = x--; return y * 100n + x; },
  },
  {
    // The same, rebound in one arm only.
    name: 'PostAfterOneArm',
    src: stateless('PostAfterOneArm', `    let x = p;
    if (c > 0n) { x = x + 10n; }
    const y = x++;
    assert(y * 100n + x === want);`),
    spec: (p, c) => { let x = p; if (c > 0n) { x = x + 10n; } const y = x++; return y * 100n + x; },
  },
  {
    // A runtime FixedArray index: reads arr[i], then bumps i.
    name: 'PostArrIdx',
    src: stateless('PostArrIdx', `    let i = p;
    const v = this.arr[i++];
    assert(v * 100n + i === want);`),
    spec: (p) => { let i = p; const v = rd(i++); return v * 100n + i; },
  },
  {
    // The index bumps the target, which the read then overwrites.
    name: 'PostArrSelf',
    src: stateless('PostArrSelf', `    let x = p;
    x = this.arr[x++];
    assert(x === want);`),
    spec: (p) => { let x = p; x = rd(x++); return x; },
  },
  {
    // A pure private helper (stack-inlined) returning its bumped parameter.
    name: 'PostHelperReturn',
    src: stateless('PostHelperReturn', `    assert(this.h(p) * 100n + c === want);`, `  private h(a: bigint): bigint {
    return a++;
  }`),
    spec: (p, c) => { const h = (a: bigint) => a++; return h(p) * 100n + c; },
  },
  {
    name: 'PostHelperDecl',
    src: stateless('PostHelperDecl', `    assert(this.h(p) + c === want);`, `  private h(a: bigint): bigint {
    const b = a--;
    return b * 100n + a;
  }`),
    spec: (p, c) => { const h = (a: bigint) => { const b = a--; return b * 100n + a; }; return h(p) + c; },
  },
  {
    // Control: postfix as a statement has no value; HEAD's bytes.
    name: 'CtlStmt',
    src: stateless('CtlStmt', `    let x = p;
    x++;
    x--;
    x++;
    for (let i = 0n; i < 2n; i++) { x--; }
    assert(x + c === want);`),
    spec: (p, c) => { let x = p; x++; x--; x++; for (let i = 0n; i < 2n; i++) { x--; } return x + c; },
    control: true,
  },
  {
    // Control: prefix yields the new value; HEAD's bytes.
    name: 'CtlPrefix',
    src: stateless('CtlPrefix', `    let x = p;
    const y = ++x;
    const z = --x;
    assert(y * 100n + z * 10n + x + c === want);`),
    spec: (p, c) => { let x = p; const y = ++x; const z = --x; return y * 100n + z * 10n + x + c; },
    control: true,
  },
  {
    // Control: a parameter operand is read through a fresh load_param temp,
    // which the rebind does not touch; HEAD's bytes.
    name: 'CtlParam',
    src: stateless('CtlParam', `    const y = p++;
    assert(y * 100n + p + c === want);`),
    spec: (p, c) => { const y = p++; return y * 100n + p + c; },
    control: true,
  },
  {
    // Control: a parameter read BEFORE its own ++ in the same expression is a
    // fresh load_param temp, so it keeps the old value; HEAD's bytes, not refused.
    name: 'CtlParamSibling',
    src: stateless('CtlParamSibling', `    const r = p + p++;
    assert(r * 100n + p + c === want);`),
    spec: (p, c) => { const r = p + p++; return r * 100n + p + c; },
    control: true,
  },
  {
    // A read AFTER the update in evaluation order sees the new value (JS).
    name: 'ReadAfterAdd',
    src: stateless('ReadAfterAdd', `    let x = p;
    const r = x++ + x;
    assert(r * 100n + x === want);`),
    spec: (p) => { let x = p; const r = x++ + x; return r * 100n + x; },
  },
  {
    name: 'ReadAfterMul',
    src: stateless('ReadAfterMul', `    let x = p;
    const r = x-- * x;
    assert(r * 100n + x === want);`),
    spec: (p) => { let x = p; const r = x-- * x; return r * 100n + x; },
  },
  {
    // A read consumed into a temp before the update (`x * 2n`) keeps the old value.
    name: 'ReadConsumedFirst',
    src: stateless('ReadConsumedFirst', `    let x = p;
    const r = x * 2n + x++;
    assert(r * 100n + x === want);`),
    spec: (p) => { let x = p; const r = x * 2n + x++; return r * 100n + x; },
  },
  {
    // An identity helper's result read BEFORE the update: must execute
    // correctly or be refused (the read is not a bare identifier operand).
    name: 'IdHelperBefore',
    src: stateless('IdHelperBefore', `    let x = p;
    const r = this.k(x) + x++;
    assert(r * 100n + x + c === want);`, `  private k(a: bigint): bigint { return a; }`),
    spec: (p, c) => { let x = p; const k = (a: bigint) => a; const r = k(x) + x++; return r * 100n + x + c; },
  },
  {
    // A ternary yielding the local, read before the update.
    name: 'TernaryBefore',
    src: stateless('TernaryBefore', `    let x = p;
    const r = (c > 0n ? x : x) + x++;
    assert(r * 100n + x === want);`),
    spec: (p, c) => { let x = p; const r = (c > 0n ? x : x) + x++; return r * 100n + x; },
  },
  {
    // Self-assignment of a postfix: x is unchanged.
    name: 'SelfAssignPost',
    src: stateless('SelfAssignPost', `    let x = p;
    x = x++;
    assert(x + c === want);`),
    spec: (p, c) => { let x = p; x = x++; return x + c; },
  },
];
/* eslint-enable prefer-const */

/**
 * F-0170 (round 2): a bare read of a local that a LATER sibling operand
 * `++`/`--`es (prefix or postfix) in the same expression would observe the
 * new value, because the read is the local's binding name and the update
 * rebinds that name before the parent operation consumes it. Every tier
 * refuses these with one shared diagnostic. Compound assignment `x op= e`
 * reads `x` first, so `x += x++` is the same shape.
 */
const READ_BEFORE_INCREMENT = (name: string) =>
  `Local variable '${name}' is read and then changed by ++/-- later in the same expression; ` +
  `the read would see the changed value, which is not source order. ` +
  `Copy it into a separate local in an earlier statement first`;

const H2 = `  private h(a: bigint, b: bigint): bigint { return a * 10n + b; }`;
const REFUSED: { name: string; src: string }[] = [
  { name: 'RefAddAssignPost', src: stateless('RefAddAssignPost', `    let x = p;
    x += x++;
    assert(x + c === want);`) },
  { name: 'RefSubAssignPostDec', src: stateless('RefSubAssignPostDec', `    let x = p;
    x -= x--;
    assert(x + c === want);`) },
  { name: 'RefAddPost', src: stateless('RefAddPost', `    let x = p;
    const r = x + x++;
    assert(r * 100n + x + c === want);`) },
  { name: 'RefSubPost', src: stateless('RefSubPost', `    let x = p;
    const r = (x - x++) * 100n + x;
    assert(r + c === want);`) },
  { name: 'RefEqPost', src: stateless('RefEqPost', `    let x = p;
    let r = 0n;
    if (x === x++) { r = 1n; }
    assert(r * 100n + x + c === want);`) },
  { name: 'RefBuiltinArgs', src: stateless('RefBuiltinArgs', `    let x = p;
    assert(max(x, x++) * 100n + x + c === want);`) },
  { name: 'RefHelperArgs', src: stateless('RefHelperArgs', `    let x = p;
    assert(this.h(x, x++) * 100n + x + c === want);`, H2) },
  { name: 'RefAddPre', src: stateless('RefAddPre', `    let x = p;
    const r = x + ++x;
    assert(r * 100n + x + c === want);`) },
  { name: 'RefAddAssignPre', src: stateless('RefAddAssignPre', `    let x = p;
    x += ++x;
    assert(x + c === want);`) },
  { name: 'RefNested', src: stateless('RefNested', `    let x = p;
    const r = x + (1n + x++);
    assert(r * 100n + x + c === want);`) },
  {
    // addOutput's values (a flattened argument list) and Zig's method-call path.
    name: 'RefAddOutputArgs',
    src: `import { StatefulSmartContract, assert } from 'runar-lang';
class RefAddOutputArgs extends StatefulSmartContract {
  a: bigint;
  b: bigint;
  constructor(a: bigint, b: bigint) { super(a, b); this.a = a; this.b = b; }
  public m(c: bigint) {
    let x = this.a + c;
    this.addOutput(1000n, x, x++);
    assert(x > 0n);
  }
}
`,
  },
  { name: 'RefAfterMerge', src: stateless('RefAfterMerge', `    let x = p;
    if (c > 0n) { x = x + 1n; } else { x = x + 2n; }
    const r = x - x--;
    assert(r * 100n + x === want);`) },
];

const PS = [-1n, 0n, 1n, 2n, 3n];
const CS = [0n, 1n];
/** The source's value, the pre-fix shifts (by 1, 10, 100, 1000) and a few strays. */
const candidates = (right: bigint): bigint[] =>
  [...new Set([0n, 1n, -1n, 10n, -10n, 100n, -100n, 101n, -101n, 99n, -99n, 1000n, -1000n, 111n, 11n].map((d) => right + d))];

/** Minimal push of a script number (MINIMALDATA). */
function pushNum(v: bigint): string {
  const b = encodeScriptNumber(v);
  if (b.length === 0) return '00';
  if (b.length === 1 && b[0]! >= 1 && b[0]! <= 16) return (0x50 + b[0]!).toString(16);
  if (b.length === 1 && b[0] === 0x81) return '4f';
  return b.length.toString(16).padStart(2, '0') + bytesToHex(b);
}

interface Verdict {
  accepted: boolean;
  error?: string;
}

/**
 * A rejection only counts when it is the script's own check failing (an
 * OP_VERIFY or the final truthiness test), not a malformed spend.
 */
const SCRIPT_REJECTION = /truthy/;

function spendStateless(lockingHex: string, args: bigint[]): Verdict {
  try {
    const ok = new Spend({
      sourceTXID: '11'.repeat(32),
      sourceOutputIndex: 0,
      sourceSatoshis: 1000,
      transactionVersion: 2,
      otherInputs: [],
      inputIndex: 0,
      inputSequence: 0xffffffff,
      lockTime: 0,
      outputs: [],
      lockingScript: LockingScript.fromHex(lockingHex),
      unlockingScript: UnlockingScript.fromHex(args.map(pushNum).join('')),
    }).validate();
    return { accepted: ok };
  } catch (e) {
    return { accepted: false, error: e instanceof Error ? e.message : String(e) };
  }
}

// ---------------------------------------------------------------------------
// Stateful shapes, through RunarContract
// ---------------------------------------------------------------------------

const stateful = (name: string, members: string) =>
  `import { StatefulSmartContract, assert } from 'runar-lang';
import type { ByteString } from 'runar-lang';
class ${name} extends StatefulSmartContract {
  st: bigint;
  constructor(st: bigint) { super(st); this.st = st; }
${members}
}
`;

const DATA = '6a0101';

/** ANF-inlined helpers (they emit an output), with real JS postfix semantics in `spec`. */
const outHelper = `  private h(a: bigint, d: ByteString): bigint {
    this.addDataOutput(0n, d);
    const b = a++;
    return b * 100n + a;
  }`;
const outHelperRet = `  private g(a: bigint, d: ByteString): bigint {
    this.addDataOutput(0n, d);
    return a++;
  }`;
const outHelperPlain = `  private k(a: bigint, d: ByteString): bigint {
    this.addDataOutput(0n, d);
    return a;
  }`;
const jsH = (a: bigint) => { const b = a++; return b * 100n + a; };
const jsG = (a: bigint) => a++;

interface StatefulShape {
  name: string;
  src: string;
  /** The unlocking arguments of `m` for a given want. */
  args: (want: bigint) => unknown[];
  /** What the source's `y` is, given the deployed st (JavaScript evaluator). */
  spec: (st: bigint) => bigint;
  /** Deployed states to try (default 0, 1, 5). */
  states?: bigint[];
  control?: boolean;
}

/**
 * `want` is offset by 1000 so its push is a 2-byte data push that no other
 * argument of the call (preimage, output witness, change fields) can equal;
 * `rewriteWant` refuses unless exactly one chunk matches.
 */
const OFF_N = 1000n;

/* eslint-disable prefer-const */
const STATEFUL: StatefulShape[] = [
  {
    // A local copied from state, bumped in expression position, written back.
    name: 'StLocal',
    src: stateful('StLocal', `  public m(want: bigint) {
    let x = this.st;
    const y = x++;
    this.st = x;
    assert(y + 1000n === want);
  }`),
    args: (w) => [w],
    spec: (st) => { let x = st; const y = x++; return y + OFF_N; },
  },
  {
    // Postfix on a reassigned parameter inside an ANF-inlined helper.
    name: 'StHelperDecl',
    src: stateful('StHelperDecl', `${outHelper}
  public m(d: ByteString, want: bigint) {
    assert(this.h(this.st, d) + 1000n === want);
  }`),
    args: (w) => [DATA, w],
    spec: (st) => jsH(st) + OFF_N,
  },
  {
    name: 'StHelperRet',
    src: stateful('StHelperRet', `${outHelperRet}
  public m(d: ByteString, want: bigint) {
    assert(this.g(this.st, d) + 1000n === want);
  }`),
    args: (w) => [DATA, w],
    spec: (st) => jsG(st) + OFF_N,
  },
  {
    // The caller has its own local named like the helper's parameter.
    name: 'StHelperCallerLocal',
    src: stateful('StHelperCallerLocal', `${outHelper}
  public m(d: ByteString, want: bigint) {
    let a = this.st;
    const r = this.h(a, d);
    assert(r + a * 10n + 1000n === want);
  }`),
    args: (w) => [DATA, w],
    spec: (st) => { const a = st; const r = jsH(a); return r + a * 10n + OFF_N; },
  },
  {
    // Postfix as an inlined helper's argument, then the caller reads the local.
    name: 'StHelperPostArg',
    src: stateful('StHelperPostArg', `${outHelperPlain}
  public m(d: ByteString, want: bigint) {
    let x = this.st;
    const r = this.k(x++, d);
    assert(r * 10n + x + 1000n === want);
  }`),
    args: (w) => [DATA, w],
    spec: (st) => { let x = st; const r = x++; return r * 10n + x + OFF_N; },
  },
  {
    // `this.arr[i++] = v` as a write target: writes cells[i], then bumps i.
    name: 'StArrWriteIdx',
    src: `import { StatefulSmartContract, assert } from 'runar-lang';
import type { FixedArray } from 'runar-lang';
class StArrWriteIdx extends StatefulSmartContract {
  st: bigint;
  cells: FixedArray<bigint, 3> = [2n, 0n, 1n];
  constructor(st: bigint) { super(st); this.st = st; }
  public m(want: bigint) {
    let i = this.st;
    this.cells[i++] = 9n;
    this.st = i;
    assert(this.cells[0n] * 100n + this.cells[1n] * 10n + this.cells[2n] + i * 1000n + 1000n === want);
  }
}
`,
    args: (w) => [w],
    states: [0n, 1n, 2n],
    spec: (st) => {
      const cells = [2n, 0n, 1n];
      let i = st;
      cells[Number(i++)] = 9n;
      return cells[0]! * 100n + cells[1]! * 10n + cells[2]! + i * 1000n + OFF_N;
    },
  },
  {
    // An output-emitting (ANF-inlined) identity helper's result read before the update.
    name: 'StIdHelperBefore',
    src: stateful('StIdHelperBefore', `${outHelperPlain}
  public m(d: ByteString, want: bigint) {
    let x = this.st;
    const r = this.k(x, d) + x++;
    assert(r * 10n + x + 1000n === want);
  }`),
    args: (w) => [DATA, w],
    spec: (st) => { let x = st; const r = x + x++; return r * 10n + x + OFF_N; },
  },
  {
    // Control: a property operand already read through a load_prop temp.
    name: 'CtlStProp',
    src: stateful('CtlStProp', `  public m(want: bigint) {
    const y = this.st++;
    assert(y + 1000n === want);
  }`),
    args: (w) => [w],
    spec: (st) => { let s = st; const y = s++; return y + OFF_N; },
    control: true,
  },
];
/* eslint-enable prefer-const */

/**
 * Replace the one `want` push in `unlocking`; fail unless exactly one chunk
 * pushes it.
 */
function rewriteWant(unlocking: UnlockingScript, from: bigint, to: bigint): UnlockingScript {
  const fromHex = bytesToHex(encodeScriptNumber(from));
  const hits = unlocking.chunks
    .map((c, i) => (c.data !== undefined && bytesToHex(Uint8Array.from(c.data)) === fromHex ? i : -1))
    .filter((i) => i >= 0);
  if (hits.length !== 1) throw new Error(`want push ${fromHex} is pushed by ${hits.length} chunks`);
  const toBytes = Array.from(encodeScriptNumber(to));
  if (toBytes.length < 2 || toBytes.length > 75) throw new Error(`rewriteWant: ${to} is out of range`);
  const chunks = unlocking.chunks.map((c, i) => (i === hits[0] ? { op: toBytes.length, data: toBytes } : c));
  return new UnlockingScript(chunks);
}

/**
 * Deploy `src` (TS reference) with `st`, build the call with whichever of
 * `wants` the SDK will build, then return the SCRIPT's verdict for each.
 */
async function verdicts(s: StatefulShape, st: bigint, wants: bigint[], disableConstantFolding: boolean): Promise<Verdict[]> {
  const compiled = compile(s.src, { fileName: `${s.name}.runar.ts`, disableConstantFolding });
  if (!compiled.artifact) {
    throw new Error(`compile failed: ${(compiled.diagnostics || []).map((d) => d.message).join('; ')}`);
  }
  const key = testKey('alice');
  const signer = new LocalSigner(key.privKey);
  const provider = new MockProvider();
  provider.addUtxo(await signer.getAddress(), {
    txid: key.privKey.slice(0, 64),
    outputIndex: 0,
    satoshis: 500_000,
    script: buildP2PKHScript(key.pubKey),
  });
  const contract = new RunarContract(compiled.artifact, [st]);
  await contract.deploy(provider, signer, {});
  const deployTx = Transaction.fromHex(provider.getBroadcastedTxs()[0]!);

  let built: bigint | undefined;
  const errors: string[] = [];
  for (const w of wants) {
    try {
      await contract.call('m', s.args(w), provider, signer, {});
      built = w;
      break;
    } catch (e) {
      errors.push(`want=${w}: ${e instanceof Error ? e.message : String(e)}`);
    }
  }
  if (built === undefined) throw new Error(`no call could be built:\n${errors.join('\n')}`);
  const callHex = provider.getBroadcastedTxs()[1]!;

  return wants.map((w) => {
    const tx = Transaction.fromHex(callHex);
    tx.inputs[0]!.unlockingScript = rewriteWant(tx.inputs[0]!.unlockingScript!, built!, w);
    try {
      return { accepted: validateContractInput(tx, 0, deployTx, 0) };
    } catch (e) {
      return { accepted: false, error: e instanceof Error ? e.message : String(e) };
    }
  });
}

// ---------------------------------------------------------------------------
// Other surfaces with postfix in expression position
// ---------------------------------------------------------------------------

/** The `.runar.ts` twin every other spelling below must compile to. */
const TWIN_TS = `import { SmartContract, assert } from 'runar-lang';
class Pf extends SmartContract {
  constructor() { super(); }
  public m(p: bigint, want: bigint) {
    let x = p;
    const y = x++;
    assert(y === want);
  }
}
`;

const SURFACES: { ext: string; src: string; /** every tier must accept it */ all: boolean }[] = [
  {
    ext: 'java',
    all: true,
    src: `package p;
import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.types.Bigint;
import static runar.lang.Builtins.assertThat;
class Pf extends SmartContract {
    Pf() { super(); }
    @Public
    void m(Bigint p, Bigint want) {
        Bigint x = p;
        Bigint y = x++;
        assertThat(y.eq(want));
    }
}
`,
  },
  {
    ext: 'sol',
    all: false,
    src: `pragma runar ^0.1.0;
contract Pf is SmartContract {
    constructor() {}
    function m(bigint p, bigint want) public {
        bigint x = p;
        bigint y = x++;
        require(y == want);
    }
}
`,
  },
  {
    ext: 'move',
    all: false,
    src: `module Pf {
    use runar::SmartContract;
    use runar::types::{Int};
    struct Pf { }
    public fun m(contract: &Pf, p: Int, want: Int) {
        let x: Int = p;
        let y: Int = x++;
        assert!(y == want, 0);
    }
}
`,
  },
];

// ---------------------------------------------------------------------------
// Cross-tier bytes and ANF
// ---------------------------------------------------------------------------

/** Canonical ANF text: sorted keys, no `sourceLoc`, bigints as numbers. */
function canonicalAnf(anf: unknown): string {
  const norm = (v: unknown): unknown => {
    if (typeof v === 'bigint') return Number(v);
    if (Array.isArray(v)) return v.map(norm);
    if (v !== null && typeof v === 'object') {
      return Object.fromEntries(
        Object.keys(v as object)
          .filter((k) => k !== 'sourceLoc')
          .sort()
          .map((k) => [k, norm((v as Record<string, unknown>)[k])]),
      );
    }
    return v;
  };
  return JSON.stringify(norm(anf));
}

function tsAnf(src: string, fileName: string, disableConstantFolding: boolean): string {
  const r = compile(src, { fileName, disableConstantFolding });
  if (!r.anf) throw new Error(`${fileName}: ${r.diagnostics.map((d) => d.message).join('; ')}`);
  return canonicalAnf(r.anf);
}

function nativeAnf(tier: Tier, path: string, disableConstantFolding: boolean): string {
  const fold = disableConstantFolding ? ['--disable-constant-folding'] : [];
  const argv = [...tier.prefix, ...(tier.id === 'zig' ? ['compile', path] : ['--source', path]), '--emit-ir', ...fold];
  const res = spawnSync(tier.cmd!, argv, { cwd: tier.cwd, encoding: 'utf-8', timeout: tier.timeoutMs, maxBuffer: 64 * 1024 * 1024 });
  if (res.error || res.status !== 0) {
    throw new Error(`${tier.id} --emit-ir exited ${res.status}: ${`${res.stderr ?? ''}${res.stdout ?? ''}`.slice(0, 400)}`);
  }
  return canonicalAnf(JSON.parse(res.stdout));
}

const sha16 = (s: string) => createHash('sha256').update(s).digest('hex').slice(0, 16);

/**
 * HEAD (a5da58881, before this fix) for the control shapes: every tier's
 * script hex (sha256 of the hex text) and the canonical ANF, fold ON / OFF.
 * CtlStProp was re-pinned on 2026-12-28 for the `_spentOutpointHash` state field.
 */
const HEAD_PINS: Record<string, { hex: { on: string; off: string }; anf: { on: string; off: string } }> = {
  CtlStmt: { hex: { on: 'ed7e67bfbc0a1985', off: 'ed7e67bfbc0a1985' }, anf: { on: '8de282a5cd376f1a', off: '8de282a5cd376f1a' } },
  CtlPrefix: { hex: { on: '831d7b8d3d7d22b4', off: '831d7b8d3d7d22b4' }, anf: { on: 'd082408c372f1b2a', off: 'd082408c372f1b2a' } },
  CtlParam: { hex: { on: '583b506690f317da', off: '583b506690f317da' }, anf: { on: 'ec1d22ef6027e420', off: 'ec1d22ef6027e420' } },
  CtlParamSibling: { hex: { on: 'e7ef2c1ef4bee7e1', off: 'e7ef2c1ef4bee7e1' }, anf: { on: '024a122e3dd1f5d9', off: '024a122e3dd1f5d9' } },
  CtlStProp: { hex: { on: 'eb31bdbb7164a535', off: 'eb31bdbb7164a535' }, anf: { on: '4a35337f56fd73d1', off: '4a35337f56fd73d1' } },
};

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers().filter((t) => t.cmd !== null);
const TS_TIER = TIERS.find((t) => t.id === 'ts');

let dir = '';
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0170-postfix-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function crossTier(name: string, src: string): void {
  const p = join(dir, `${name}.runar.ts`);
  writeFileSync(p, src);
  for (const off of [false, true]) {
    const ref = compileHex(off ? foldOff(TS_TIER!) : TS_TIER!, p);
    const refAnf = tsAnf(src, `${name}.runar.ts`, off);
    for (const t of TIERS) {
      if (t.id === 'ts') continue;
      expect(compileHex(off ? foldOff(t) : t, p), `${t.id} hex fold ${off ? 'off' : 'on'}`).toBe(ref);
      expect(nativeAnf(t, p, off), `${t.id} anf fold ${off ? 'off' : 'on'}`).toBe(refAnf);
    }
  }
}

describe('F-0170: postfix x++ / x-- in expression position yields the OLD value — seven tiers, executed on @bsv/sdk', () => {
  it('the TS reference and at least one other tier are available (all seven in CI)', () => {
    expect(TS_TIER).toBeDefined();
    expect(TIERS.length).toBeGreaterThanOrEqual(2);
    if (isCiEnv(process.env)) expect(TIERS.length).toBe(7);
  });

  for (const s of STATELESS) {
    for (const fold of ['on', 'off'] as const) {
      it(`${s.name} (fold ${fold}): the script accepts exactly the JavaScript evaluator's value`, () => {
        const c = compile(s.src, { fileName: `${s.name}.runar.ts`, disableConstantFolding: fold === 'off' });
        expect(c.artifact, c.diagnostics.map((d) => d.message).join('; ')).toBeDefined();
        const bad: string[] = [];
        for (const p of PS) {
          for (const cc of CS) {
            const right = s.spec(p, cc);
            for (const w of candidates(right)) {
              const v = spendStateless(c.artifact!.script, [p, cc, w]);
              if (v.accepted !== (w === right)) bad.push(`p=${p} c=${cc} want=${w} accepted=${v.accepted} (source: ${right})`);
              if (!v.accepted && w !== right && !SCRIPT_REJECTION.test(v.error ?? '')) {
                bad.push(`p=${p} c=${cc} want=${w} rejected for another reason: ${v.error}`);
              }
            }
          }
        }
        expect(bad).toEqual([]);
      }, 120_000);
    }

    it(`${s.name}: every tier emits the TS reference's bytes and ANF, fold ON and OFF`, () => {
      crossTier(s.name, s.src);
    }, 600_000);
  }

  for (const s of STATEFUL) {
    for (const fold of ['on', 'off'] as const) {
      it(`${s.name} (fold ${fold}): the script accepts exactly the JavaScript evaluator's value`, async () => {
        for (const st of s.states ?? [0n, 1n, 5n]) {
          const right = s.spec(st);
          const wrong = [-100n, -2n, -1n, 1n, 2n, 100n].map((d) => right + d);
          const wants = [right, ...wrong];
          const got = await verdicts(s, st, wants, fold === 'off');
          expect({ st, accepts: wants.filter((_, i) => got[i]!.accepted) }).toEqual({ st, accepts: [right] });
          for (const [i, v] of got.entries()) {
            if (!v.accepted) expect(v.error ?? '', `st=${st} want=${wants[i]}`).toMatch(SCRIPT_REJECTION);
          }
        }
      }, 300_000);
    }

    it(`${s.name}: every tier emits the TS reference's bytes and ANF, fold ON and OFF`, () => {
      crossTier(s.name, s.src);
    }, 600_000);
  }

  it('the .runar.ts twin of the other surfaces accepts want = p and rejects want = p + 1', () => {
    const c = compile(TWIN_TS, { fileName: 'Pf.runar.ts' });
    expect(c.artifact, c.diagnostics.map((d) => d.message).join('; ')).toBeDefined();
    for (const p of PS) {
      expect(spendStateless(c.artifact!.script, [p, p]).accepted, `p=${p} want=p`).toBe(true);
      const v = spendStateless(c.artifact!.script, [p, p + 1n]);
      expect(v.accepted, `p=${p} want=p+1`).toBe(false);
      expect(v.error ?? '').toMatch(SCRIPT_REJECTION);
    }
  });

  for (const s of SURFACES) {
    it(`.runar.${s.ext}: every tier ${s.all ? 'emits' : 'refuses, or emits'} the .runar.ts twin's bytes`, () => {
      const twin = join(dir, 'Pf.runar.ts');
      writeFileSync(twin, TWIN_TS);
      const sub = mkdtempSync(join(dir, `${s.ext}-`));
      const p = join(sub, `Pf.runar.${s.ext}`);
      writeFileSync(p, s.src);
      let accepted = 0;
      for (const off of [false, true]) {
        const ref = compileHex(off ? foldOff(TS_TIER!) : TS_TIER!, twin);
        for (const t of TIERS) {
          const tt = off ? foldOff(t) : t;
          const { verdict, diag } = judge(tt, p);
          if (verdict === 'rejected') {
            expect(s.all, `${t.id} refused .runar.${s.ext}: ${diag.slice(0, 300)}`).toBe(false);
            continue;
          }
          accepted++;
          expect(compileHex(tt, p), `${t.id} .runar.${s.ext} hex fold ${off ? 'off' : 'on'}`).toBe(ref);
        }
      }
      // Not vacuous: at least one tier compiled this spelling.
      expect(accepted).toBeGreaterThan(0);
    }, 600_000);
  }

  for (const r of REFUSED) {
    it(`${r.name}: every tier refuses a read before a later ++/-- of the same local, with the shared diagnostic (fold ON and OFF)`, () => {
      const c = compile(r.src, { fileName: `${r.name}.runar.ts` });
      expect(c.artifact, 'the TS reference compiled it').toBeUndefined();
      expect(c.diagnostics.map((d) => d.message).join('\n')).toContain(READ_BEFORE_INCREMENT('x'));
      const p = join(dir, `${r.name}.runar.ts`);
      writeFileSync(p, r.src);
      const got: Record<string, string> = {};
      for (const off of [false, true]) {
        for (const t of TIERS) {
          const { verdict, diag } = judge(off ? foldOff(t) : t, p);
          got[`${t.id} fold ${off ? 'off' : 'on'}`] =
            verdict === 'rejected'
              ? diag.includes(READ_BEFORE_INCREMENT('x'))
                ? 'refused'
                : `refused with another diagnostic: ${diag.slice(0, 300)}`
              : 'ACCEPTED';
        }
      }
      expect(got).toEqual(Object.fromEntries(Object.keys(got).map((k) => [k, 'refused'])));
    }, 600_000);
  }

  for (const [name, pin] of Object.entries(HEAD_PINS)) {
    it(`${name} (control): every tier emits HEAD's ANF and bytes, fold ON and OFF`, () => {
      const s = [...STATELESS, ...STATEFUL].find((x) => x.name === name)!;
      const p = join(dir, `${name}-pin.runar.ts`);
      writeFileSync(p, s.src);
      for (const fold of ['on', 'off'] as const) {
        const off = fold === 'off';
        expect(sha16(tsAnf(s.src, `${name}.runar.ts`, off)), `ts anf fold ${fold}`).toBe(pin.anf[fold]);
        for (const t of TIERS) {
          expect(sha16(compileHex(off ? foldOff(t) : t, p)), `${t.id} hex fold ${fold}`).toBe(pin.hex[fold]);
          if (t.id !== 'ts') expect(sha16(nativeAnf(t, p, off)), `${t.id} anf fold ${fold}`).toBe(pin.anf[fold]);
        }
      }
    }, 600_000);
  }

  it('every control shape is pinned', () => {
    expect(Object.keys(HEAD_PINS).sort()).toEqual(
      [...STATELESS, ...STATEFUL].filter((s) => s.control).map((s) => s.name).sort(),
    );
  });
});
