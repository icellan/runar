/**
 * Constant folding — evaluates compile-time-known expressions in ANF IR.
 *
 * If both operands of a binary operation are `load_const`, the result is
 * computed at compile time and the binding is replaced with a `load_const`.
 * Similarly, unary operations on constants are folded. Folded constants
 * are propagated through subsequent bindings.
 */

import type {
  ANFProgram,
  ANFMethod,
  ANFBinding,
  ANFValue,
} from '../ir/index.js';
import { UnknownANFKindError } from 'runar-ir-schema';
import { collectRefsFromValue, eliminateDeadBindingsAmong, positionalMethods } from './dce.js';

// ---------------------------------------------------------------------------
// Constant value type
// ---------------------------------------------------------------------------

type ConstValue = string | bigint | boolean;

/**
 * Upper end of the domain `sqrt` is exact on, shared with the emitted script
 * and the reference interpreter. The script enforces it with
 * `OP_SIZE <63> OP_LESSTHAN OP_VERIFY`, and a minimally-encoded script number
 * of at most 62 bytes is at most 2^495 - 1.
 */
const SQRT_DOMAIN_LIMIT = 1n << 495n;

/**
 * Upper end of the domain `pow` is exact on, shared with the emitted script
 * and the reference interpreter. `passes/05-stack-lower.ts#lowerPow` unrolls
 * exactly 32 conditional multiplies and enforces the bound with
 * `OP_DUP <0> <33> OP_WITHIN OP_VERIFY`.
 */
const POW_EXPONENT_LIMIT = 32n;

/**
 * Unroll count of the emitted `gcd` loop (`passes/05-stack-lower.ts#lowerGcd`).
 * Past it the script aborts (F-0049), so the folder declines there and leaves
 * the abort to the script (N-029). `log2` is
 * exact for every n > 0 since N-103 and needs no such bound.
 */
const GCD_ITERATIONS = 256;

// ---------------------------------------------------------------------------
// Binary operation evaluation
// ---------------------------------------------------------------------------

function evalBinOp(op: string, left: ConstValue, right: ConstValue): ConstValue | null {
  // Arithmetic operations (bigint only)
  if (typeof left === 'bigint' && typeof right === 'bigint') {
    switch (op) {
      case '+': return left + right;
      case '-': return left - right;
      case '*': return left * right;
      case '/':
        if (right === 0n) return null; // division by zero — leave it
        return left / right;
      case '%':
        if (right === 0n) return null;
        return left % right;
      case '===': return left === right;
      case '!==': return left !== right;
      case '<': return left < right;
      case '>': return left > right;
      case '<=': return left <= right;
      case '>=': return left >= right;
      // OP_AND/OP_OR/OP_XOR/OP_LSHIFT/OP_RSHIFT operate on the operands'
      // raw script-number BYTES, not their numeric value — native bigint
      // folding produces results that differ from the deployed script (e.g.
      // 255 << 1 is 254 on-chain, not 510; 255 & 1 aborts). Never fold them;
      // emit the opcode so runtime byte-array semantics govern. (See
      // vm/utils scriptNumber* + the interpreter, which model the same
      // semantics for TestContract.)
      case '&':
      case '|':
      case '^':
      case '<<':
      case '>>':
        return null;
      default: return null;
    }
  }

  // Boolean operations
  if (typeof left === 'boolean' && typeof right === 'boolean') {
    switch (op) {
      case '&&': return left && right;
      case '||': return left || right;
      case '===': return left === right;
      case '!==': return left !== right;
      default: return null;
    }
  }

  // String (ByteString) operations
  if (typeof left === 'string' && typeof right === 'string') {
    switch (op) {
      case '+':
        // Validate both operands are valid hex before concatenating
        if (!/^[0-9a-fA-F]*$/.test(left) || !/^[0-9a-fA-F]*$/.test(right)) return null;
        return left + right; // concatenation
      // F-160: OP_EQUAL compares the DECODED bytes and hex decoding ignores
      // case, so 'aa' === 'AA' is true on-chain. Compare hex case-insensitively;
      // anything that is not hex keeps the exact text comparison.
      case '===': return hexEqual(left, right);
      case '!==': return !hexEqual(left, right);
      default: return null;
    }
  }

  // Cross-type equality
  if (op === '===') return false;
  if (op === '!==') return true;

  return null;
}

function hexEqual(left: string, right: string): boolean {
  if (/^[0-9a-fA-F]*$/.test(left) && /^[0-9a-fA-F]*$/.test(right)) {
    return left.toLowerCase() === right.toLowerCase();
  }
  return left === right;
}

// ---------------------------------------------------------------------------
// Unary operation evaluation
// ---------------------------------------------------------------------------

function evalUnaryOp(op: string, operand: ConstValue): ConstValue | null {
  if (typeof operand === 'boolean') {
    switch (op) {
      case '!': return !operand;
      default: return null;
    }
  }

  if (typeof operand === 'bigint') {
    switch (op) {
      case '-': return -operand;
      // OP_INVERT flips the operand's script-number bytes, not native ~n.
      // Never fold; emit the opcode so runtime semantics govern.
      case '~': return null;
      case '!': return operand === 0n;
      default: return null;
    }
  }

  return null;
}

// ---------------------------------------------------------------------------
// Builtin call evaluation (pure math functions only)
// ---------------------------------------------------------------------------

function evalBuiltinCall(func: string, args: ConstValue[]): ConstValue | null {
  // Only fold pure math builtins with bigint arguments
  const bigintArgs = args.filter((a): a is bigint => typeof a === 'bigint');
  if (bigintArgs.length !== args.length) return null;

  switch (func) {
    case 'abs':
      if (bigintArgs.length !== 1) return null;
      return bigintArgs[0]! < 0n ? -bigintArgs[0]! : bigintArgs[0]!;
    case 'min':
      if (bigintArgs.length !== 2) return null;
      return bigintArgs[0]! < bigintArgs[1]! ? bigintArgs[0]! : bigintArgs[1]!;
    case 'max':
      if (bigintArgs.length !== 2) return null;
      return bigintArgs[0]! > bigintArgs[1]! ? bigintArgs[0]! : bigintArgs[1]!;
    case 'safediv':
      if (bigintArgs.length !== 2 || bigintArgs[1]! === 0n) return null;
      return bigintArgs[0]! / bigintArgs[1]!;
    case 'safemod':
      if (bigintArgs.length !== 2 || bigintArgs[1]! === 0n) return null;
      return bigintArgs[0]! % bigintArgs[1]!;
    case 'clamp': {
      if (bigintArgs.length !== 3) return null;
      const [val, lo, hi] = bigintArgs as [bigint, bigint, bigint];
      // The script is `<val> <lo> OP_MAX <hi> OP_MIN`: min(max(val, lo), hi).
      // That differs from `val < lo ? lo : ...` once lo > hi (N-029).
      const m = val > lo ? val : lo;
      return m < hi ? m : hi;
    }
    case 'sign': {
      if (bigintArgs.length !== 1) return null;
      const n = bigintArgs[0]!;
      return n > 0n ? 1n : n < 0n ? -1n : 0n;
    }
    case 'pow': {
      if (bigintArgs.length !== 2) return null;
      const [base, exp] = bigintArgs as [bigint, bigint];
      // Decline outside the domain the emitted script GUARANTEES and ENFORCES
      // (`passes/05-stack-lower.ts#lowerPow`): 0 <= exp <= 32, the number of
      // unrolled conditional multiplies. The old bound was 256, which folded
      // exponents the script CLAMPED to 32 — so for 33 <= exp <= 256 the
      // fold-ON and fold-OFF scripts accepted mutually exclusive inputs
      // (R-169, the `pow` half). Outside the bound the script now aborts, so
      // declining here leaves the guarded script in place rather than
      // substituting a value it would have refused.
      if (exp < 0n || exp > POW_EXPONENT_LIMIT) return null;
      let result = 1n;
      for (let i = 0n; i < exp; i++) result *= base;
      return result;
    }
    case 'mulDiv': {
      if (bigintArgs.length !== 3) return null;
      const [a, b, c] = bigintArgs as [bigint, bigint, bigint];
      if (c === 0n) return null;
      return (a * b) / c;
    }
    case 'percentOf': {
      if (bigintArgs.length !== 2) return null;
      return (bigintArgs[0]! * bigintArgs[1]!) / 10000n;
    }
    case 'sqrt': {
      if (bigintArgs.length !== 1) return null;
      const n = bigintArgs[0]!;
      // Decline outside the domain the emitted script GUARANTEES and ENFORCES
      // (`passes/05-stack-lower.ts#lowerSqrt`): n >= 0 and n encodable in <= 62
      // script bytes. Outside it the compiled script aborts, so folding to a
      // value here would make `sqrt(k)` mean one thing folded and another
      // executed — R-169 exactly. Declining leaves the guarded script in place.
      if (n < 0n || n >= SQRT_DOMAIN_LIMIT) return null;
      if (n === 0n) return 0n;
      let guess = n;
      for (let i = 0; i < 256; i++) {
        const next = (guess + n / guess) / 2n;
        if (next >= guess) break;
        guess = next;
      }
      return guess;
    }
    case 'gcd': {
      if (bigintArgs.length !== 2) return null;
      let a = bigintArgs[0]! < 0n ? -bigintArgs[0]! : bigintArgs[0]!;
      let b = bigintArgs[1]! < 0n ? -bigintArgs[1]! : bigintArgs[1]!;
      // The script runs at most GCD_ITERATIONS Euclid steps; if that is not
      // enough it aborts (F-0049). Decline, so the abort survives (N-029).
      for (let i = 0; i < GCD_ITERATIONS && b !== 0n; i++) { const t = b; b = a % b; a = t; }
      if (b !== 0n) return null;
      return a;
    }
    case 'divmod': {
      if (bigintArgs.length !== 2 || bigintArgs[1]! === 0n) return null;
      return bigintArgs[0]! / bigintArgs[1]!;
    }
    case 'log2': {
      if (bigintArgs.length !== 1) return null;
      const n = bigintArgs[0]!;
      // The script aborts for n <= 0 (N-103): decline, so the abort survives.
      if (n <= 0n) return null;
      return BigInt(n.toString(2).length - 1);
    }
    case 'bool': {
      if (bigintArgs.length !== 1) return null;
      return bigintArgs[0]! !== 0n;
    }
    default:
      return null;
  }
}

// ---------------------------------------------------------------------------
// Constant propagation environment
// ---------------------------------------------------------------------------

class ConstEnv {
  private constants = new Map<string, ConstValue>();

  set(name: string, value: ConstValue): void {
    this.constants.set(name, value);
  }

  get(name: string): ConstValue | undefined {
    return this.constants.get(name);
  }

  has(name: string): boolean {
    return this.constants.has(name);
  }

  delete(name: string): void {
    this.constants.delete(name);
  }

  /** Clone the environment (for if-branch isolation). */
  clone(): ConstEnv {
    const env = new ConstEnv();
    for (const [k, v] of this.constants) {
      env.constants.set(k, v);
    }
    return env;
  }
}

// ---------------------------------------------------------------------------
// Fold bindings
// ---------------------------------------------------------------------------

function foldBindings(bindings: ANFBinding[], env: ConstEnv): ANFBinding[] {
  const result: ANFBinding[] = [];

  for (const binding of bindings) {
    const folded = foldBinding(binding, env);
    result.push(folded);
  }

  return result;
}

function foldBinding(binding: ANFBinding, env: ConstEnv): ANFBinding {
  const { name, value } = binding;
  const foldedValue = foldValue(value, env);

  // If the folded value is a load_const, register in the environment.
  // Skip @ref: prefixed strings — they are binding aliases, not real constants.
  //
  // A name may be bound more than once (reassignment, or a user local that
  // shares a compiler temp's name). The env must track the LATEST binding:
  // a rebinding to a non-constant drops the old constant, or later uses
  // would fold with a value the name no longer holds (N-064).
  //
  // N-397: an `@ref:<t>` alias (what `const x = 7n` lowers to) is not itself a
  // constant, but when its target currently holds one the alias holds the
  // same value, so later uses of the alias fold too. The binding stays an
  // alias; the prune removes it if the fold orphaned it.
  const v = foldedValue.kind === 'load_const' ? foldedValue.value : undefined;
  if (v !== undefined && !(typeof v === 'string' && v.startsWith('@ref:'))) {
    env.set(name, v);
  } else if (typeof v === 'string' && v.startsWith('@ref:') && env.has(v.slice(5))) {
    env.set(name, env.get(v.slice(5))!);
  } else {
    env.delete(name);
  }

  const result: ANFBinding = { name, value: foldedValue };
  if (binding.sourceLoc) result.sourceLoc = binding.sourceLoc;
  return result;
}

/** Every name bound in `bindings`, including inside nested if arms and loop bodies. */
function boundNames(bindings: ANFBinding[], out: Set<string> = new Set()): Set<string> {
  for (const b of bindings) {
    out.add(b.name);
    if (b.value.kind === 'if') {
      boundNames(b.value.then, out);
      boundNames(b.value.else, out);
    } else if (b.value.kind === 'loop') {
      boundNames(b.value.body, out);
    }
  }
  return out;
}

function foldValue(value: ANFValue, env: ConstEnv): ANFValue {
  switch (value.kind) {
    case 'load_const':
      return value;

    case 'load_param':
      return value;

    case 'load_prop':
      return value;

    case 'bin_op': {
      const leftConst = env.get(value.left);
      const rightConst = env.get(value.right);

      if (leftConst !== undefined && rightConst !== undefined) {
        const result = evalBinOp(value.op, leftConst, rightConst);
        if (result !== null) {
          return { kind: 'load_const', value: result };
        }
      }

      return value;
    }

    case 'unary_op': {
      const operandConst = env.get(value.operand);

      if (operandConst !== undefined) {
        const result = evalUnaryOp(value.op, operandConst);
        if (result !== null) {
          return { kind: 'load_const', value: result };
        }
      }

      return value;
    }

    case 'call': {
      // Fold pure math builtins when all args are constants
      const allConst = value.args.every(a => env.has(a));
      if (allConst) {
        const constArgs = value.args.map(a => env.get(a)!);
        const folded = evalBuiltinCall(value.func, constArgs);
        if (folded !== null) {
          return { kind: 'load_const', value: folded };
        }
      }
      return value;
    }

    case 'method_call':
      return value;

    case 'if': {
      // Fold both arms independently, ALWAYS — including when the condition is
      // a compile-time constant.
      //
      // This pass used to "optimise" a statically-known condition by blanking
      // the untaken arm (`else: []`) while LEAVING the `if` node itself in
      // place, and by propagating the taken arm's constants into the enclosing
      // env. Both halves of that were unsound:
      //
      //   * An arm is not a free-floating list of bindings — it carries a
      //     STACK-SHAPE CONTRACT that 04-anf-lower establishes and
      //     05-stack-lower depends on. An `if` that declares `results` ends
      //     BOTH arms with the identical `__merge$<i>` block
      //     (`appendBranchResults`), which is what makes the declaration true:
      //     `lowerIf` trims each arm to `results.length` and adopts the slots
      //     by the declared ORDER. Blanking one arm leaves the node still
      //     declaring K results that the arm no longer holds, so the reconcile
      //     adopts slots that are not the results — every post-branch operand
      //     then resolves one or more slots off. At K=2 that miscompiled
      //     SILENTLY: the deployed
      //     script accepted spends the source rejects and rejected spends the
      //     source accepts. At K=1 it surfaced as `value 'tN' not found on
      //     stack`, i.e. a compile-time rejection of source that compiles fine
      //     with folding disabled.
      //   * Propagating the taken arm's constants outward is only sound if the
      //     other arm is really gone. The `if` node survives this pass, so both
      //     arms are still emitted and either can run.
      //
      // Correct dead-arm elimination would have to delete the `if` and splice
      // the live arm into the parent, re-establishing the parent's shape. That
      // is a lowering-level rewrite, not a fold, so it does not live here. The
      // bytes given up are the statically-dead arm's ops, which never execute.
      const thenEnv = env.clone();
      const elseEnv = env.clone();
      const foldedThen = foldBindings(value.then, thenEnv);
      const foldedElse = foldBindings(value.else, elseEnv);

      // N-064: a name either arm rebinds may hold the arm's value after the
      // if (that is how a branch reassigns a local), so the enclosing env's
      // constant for it is stale past this point.
      for (const n of boundNames(value.then)) env.delete(n);
      for (const n of boundNames(value.else)) env.delete(n);

      return { ...value, then: foldedThen, else: foldedElse };
    }

    case 'loop': {
      // Fold loop body. N-064: the body runs once per iteration, so a name it
      // rebinds holds the entry constant only in iteration 0 — it is not a
      // constant inside the body, nor after the loop.
      const rebound = boundNames(value.body);
      const bodyEnv = env.clone();
      for (const n of rebound) bodyEnv.delete(n);
      // F-0092: the iteration variable shadows any outer binding of the same
      // name inside the body (stack lowering resolves a body read of it to the
      // per-iteration slot), so an outer constant must not fold it.
      bodyEnv.delete(value.iterVar);
      const foldedBody = foldBindings(value.body, bodyEnv);
      for (const n of rebound) env.delete(n);
      return { ...value, body: foldedBody };
    }

    case 'assert': {
      // Check if assertion is a known constant
      const assertConst = env.get(value.value);
      if (assertConst === true) {
        // Assertion is always true — it's a no-op, but we keep it for safety.
        // A more aggressive optimizer could remove it.
        return value;
      }
      if (assertConst === false) {
        // Assertion is always false — this is a compile-time error.
        // We leave it in; the runtime will fail.
        return value;
      }
      return value;
    }

    case 'update_prop':
      return value;

    case 'get_state_script':
      return value;

    case 'check_preimage':
      return value;

    case 'deserialize_state':
      return value;

    case 'add_output':
      return value;

    case 'add_raw_output':
      return value;

    case 'add_data_output':
      return value;

    case 'array_literal':
      return value;

    case 'raw_script':
      // Opaque byte span — never folded. Bytes are byte-canonical and the
      // EC / peephole optimizers treat it as a hard barrier.
      return value;

    default: {
      const unknown = value as { kind: string };
      throw new UnknownANFKindError(unknown.kind, 'constant-fold.foldValue');
    }
  }
}

// ---------------------------------------------------------------------------
// Fold a method
// ---------------------------------------------------------------------------

function foldMethod(method: ANFMethod): ANFMethod {
  const env = new ConstEnv();
  const foldedBody = foldBindings(method.body, env);

  return {
    ...method,
    body: foldedBody,
  };
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Apply constant folding to an ANF program.
 *
 * For each method, evaluates compile-time-known expressions and replaces
 * them with `load_const` bindings. Also propagates constants through
 * the binding chain so that downstream operations can be folded too.
 */
export function foldConstants(program: ANFProgram): ANFProgram {
  // F-0253: a fold drops reads of its operands, which moves the slots that a
  // positional asm() span pops. Those methods are not folded.
  const positional = positionalMethods(program);
  const foldedMethods = program.methods.map((m) => (positional.has(m.name) ? m : foldMethod(m)));

  return {
    ...program,
    methods: foldedMethods,
  };
}

/**
 * N-138: `foldConstants`, then removal of the operand bindings the fold orphaned.
 *
 * `foldConstants` rewrites `t1 = -t0` to the constant `t1 = -1` but leaves
 * `t0 = 1` in place, and stack lowering then pushes it and drops it again
 * (`51 4f 7b 7c a0 77` for `a > -1n`). Only names that some binding referenced
 * BEFORE folding are removal candidates, so a binding that was already dead is
 * left exactly as it was and output for a program the fold did not touch is
 * unchanged. `foldConstants` itself stays a pure rewrite (the IR path relies
 * on that, see compileFromANF).
 */
export function foldConstantsAndPrune(program: ANFProgram): ANFProgram {
  const candidates = program.methods.map((m) => {
    const refs = new Set<string>();
    for (const b of m.body) collectRefsFromValue(b.value, refs);
    return refs;
  });
  return eliminateDeadBindingsAmong(foldConstants(program), candidates);
}

// ---------------------------------------------------------------------------
// Dead binding elimination
// ---------------------------------------------------------------------------
//
// The DCE pass lives in its own discrete module now (`./dce.ts`). This
// re-export preserves the legacy `eliminateDeadBindings` symbol on
// `constant-fold` so existing imports keep compiling.
export { eliminateDeadBindings } from './dce.js';
