/**
 * Pass 3: Type-Check
 *
 * Type-checks the Rúnar AST. Builds type environments from properties,
 * constructor parameters, and method parameters, then verifies all
 * expressions have consistent types.
 */

import type {
  ContractNode,
  MethodNode,
  PropertyNode,
  Statement,
  Expression,
  TypeNode,
  OperandType,
  SourceLocation,
} from '../ir/index.js';
import type { CompilerDiagnostic } from '../errors.js';
import { makeDiagnostic } from '../errors.js';
import { computeSideEffectSummary } from './side-effect-summary.js';
import { aliasingMethod, continuationVerdict } from './continuation-rules.js';
import { isBuiltinName } from '../ir/builtin-arity.js';
import { comparesCurrentBlockHeightToTimestamp, contractReadsLocktime, hasUnpinnedLocktimeGate, lowersAsIntrinsic } from './locktime-domain.js';
import type { MethodEffects, SideEffectSummary } from './side-effect-summary.js';

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

export interface TypeCheckResult {
  typedContract: ContractNode; // Same AST, types verified
  errors: CompilerDiagnostic[];
}

/** N-321: cap on a typecheck message; mirrored in every tier. */
export const MAX_DIAGNOSTIC_CHARS = 1024;

function capDiagnostic(d: CompilerDiagnostic): CompilerDiagnostic {
  if (d.message.length <= MAX_DIAGNOSTIC_CHARS) return d;
  let cut = MAX_DIAGNOSTIC_CHARS;
  const c = d.message.charCodeAt(cut);
  if (c >= 0xdc00 && c <= 0xdfff) cut--; // do not split a surrogate pair
  return { ...d, message: `${d.message.slice(0, cut)}...(${d.message.length - cut} more bytes elided)` };
}

/**
 * Type-check a Rúnar AST. Returns the same AST (no transformation) plus
 * any type errors found.
 */
export function typecheck(contract: ContractNode): TypeCheckResult {
  const errors: CompilerDiagnostic[] = [];
  const checker = new TypeChecker(contract, errors);

  checker.checkPropertyInitializers();
  checker.checkConstructor();
  for (const method of contract.methods) {
    checker.checkMethod(method);
  }
  errors.push(...checkPreimageCheckedOnEveryPath(contract));
  errors.push(...checkExtractorsReadCheckedPreimages(contract));

  return { typedContract: contract, errors: errors.map(capDiagnostic) };
}

// ---------------------------------------------------------------------------
// GK-GAP-010: a public method's SigHashPreimage parameter must reach
// checkPreimage on every path
// ---------------------------------------------------------------------------

/** The diagnostic every tier shares. */
export function preimageNotCheckedMessage(method: string, param: string): string {
  return (
    `public method '${method}' must assert checkPreimage(${param}) on every path`
  );
}

const isPreimageType = (t: TypeNode): boolean =>
  t.kind === 'primitive_type' && t.name === 'SigHashPreimage';

/**
 * spec/type-system.md 4.2: a SigHashPreimage parameter of a public method is
 * checked exactly once. The affine checker refuses a second consumption; this
 * refuses none. Every field an extractor reads from an unchecked preimage is
 * chosen by the spender.
 *
 * A must-analysis over the AST. A parameter counts as checked by a statement
 * list when `checkPreimage(p)` is the asserted condition of `assert(...)` (the
 * whole condition or any conjunct of its top-level `&&` chain) with `p` the
 * parameter or a local alias of it, or when it is passed to a private method
 * that itself checks that parameter on every path, at a point every execution
 * of the list reaches (R2-GK010-ASSERT: a discarded, bound, negated, `||`-ed,
 * compared or ternary-wrapped call, or one used as an `if` / ternary condition
 * or returned from a helper, checks nothing):
 *   - an `if` checks it only if both arms do (a missing else checks nothing);
 *   - a ternary checks it only if both arms do;
 *   - the right operand of `&&` / `||` checks nothing (short-circuit);
 *   - a `for` loop body checks nothing (the bound may be zero);
 *   - a `return` ends its path: a private method checks a parameter only if
 *     every `return` (and the fall-through end) is reached after the check,
 *     and an arm that returns drops out of the join after its `if`.
 * A name assigned anywhere in the method body (the parameter itself or a
 * local) never stands for a parameter: after `a = other` it no longer holds
 * the parameter's value on every path.
 */
/** The operands of a top-level `&&` chain (`e` itself if it is not one). */
function conjuncts(e: Expression): Expression[] {
  return e.kind === 'binary_expr' && e.op === '&&' ? [...conjuncts(e.left), ...conjuncts(e.right)] : [e];
}

/** Every name assigned anywhere in `stmts` (it never stands for a preimage). */
function collectReassignedNames(stmts: readonly Statement[], out: Set<string> = new Set()): Set<string> {
  for (const st of stmts) {
    if (st.kind === 'assignment' && st.target.kind === 'identifier') out.add(st.target.name);
    else if (st.kind === 'if_statement') {
      collectReassignedNames(st.then, out);
      collectReassignedNames(st.else ?? [], out);
    } else if (st.kind === 'for_statement') collectReassignedNames(st.body, out);
  }
  return out;
}

/** The private method a call targets (`this.m(...)` / `m(...)`), if any. */
function privateCallTarget(callee: Expression, privates: ReadonlyMap<string, MethodNode>): MethodNode | undefined {
  if (callee.kind === 'property_access' || callee.kind === 'member_expr') return privates.get(callee.property);
  if (callee.kind === 'identifier') return privates.get(callee.name);
  return undefined;
}

function checkPreimageCheckedOnEveryPath(contract: ContractNode): CompilerDiagnostic[] {
  type Aliases = Map<string, string>;
  const privates = new Map<string, MethodNode>();
  for (const m of contract.methods) if (m.visibility !== 'public') privates.set(m.name, m);
  const memo = new Map<string, Set<number>>();

  let reassigned = new Set<string>();
  const collectReassigned = collectReassignedNames;
  const resolve = (e: Expression, aliases: Aliases): string | undefined =>
    e.kind === 'identifier' && !reassigned.has(e.name) ? aliases.get(e.name) : undefined;
  const union = (a: Set<string>, b: Set<string>): Set<string> => new Set([...a, ...b]);
  const intersect = (a: Set<string>, b: Set<string>): Set<string> => new Set([...a].filter((x) => b.has(x)));

  const privateTarget = (callee: Expression): MethodNode | undefined => privateCallTarget(callee, privates);

  const mustParams = (m: MethodNode, stack: ReadonlySet<string>): Set<number> => {
    const cached = memo.get(m.name);
    if (cached) return cached;
    if (stack.has(m.name)) return new Set();
    const aliases: Aliases = new Map();
    for (const p of m.params) if (isPreimageType(p.type)) aliases.set(p.name, p.name);
    const outer = reassigned;
    reassigned = collectReassigned(m.body);
    const exits: Set<string>[] = [];
    const fall = walk(m.body, new Set(), new Map(aliases), new Set([...stack, m.name]), exits);
    if (fall !== null) exits.push(fall);
    const done = exits.reduce(intersect);
    reassigned = outer;
    const result = new Set<number>();
    m.params.forEach((p, i) => {
      if (aliases.has(p.name) && done.has(p.name)) result.add(i);
    });
    memo.set(m.name, result);
    return result;
  };

  const exprMust = (e: Expression, aliases: Aliases, stack: ReadonlySet<string>): Set<string> => {
    switch (e.kind) {
      case 'call_expr': {
        let out = new Set<string>();
        for (const a of e.args) out = union(out, exprMust(a, aliases, stack));
        if (e.callee.kind === 'member_expr') out = union(out, exprMust(e.callee.object, aliases, stack));
        // R2-GK010-ASSERT: the call alone checks nothing; only an asserted
        // conjunct does (the `assert` branch below).
        if (e.callee.kind === 'identifier' && e.callee.name === 'checkPreimage') return out;
        if (e.callee.kind === 'identifier' && e.callee.name === 'assert') {
          for (const c of e.args[0] ? conjuncts(e.args[0]) : []) {
            if (c.kind === 'call_expr' && c.callee.kind === 'identifier' && c.callee.name === 'checkPreimage' && c.args[0]) {
              const origin = resolve(c.args[0], aliases);
              if (origin !== undefined) out.add(origin);
            }
          }
          return out;
        }
        const target = privateTarget(e.callee);
        if (target) {
          for (const i of mustParams(target, stack)) {
            const origin = e.args[i] ? resolve(e.args[i]!, aliases) : undefined;
            if (origin !== undefined) out.add(origin);
          }
        }
        return out;
      }
      case 'binary_expr':
        if (e.op === '&&' || e.op === '||') return exprMust(e.left, aliases, stack);
        return union(exprMust(e.left, aliases, stack), exprMust(e.right, aliases, stack));
      case 'ternary_expr':
        return union(
          exprMust(e.condition, aliases, stack),
          intersect(exprMust(e.consequent, aliases, stack), exprMust(e.alternate, aliases, stack)),
        );
      case 'unary_expr':
        return exprMust(e.operand, aliases, stack);
      case 'index_access':
        return union(exprMust(e.object, aliases, stack), exprMust(e.index, aliases, stack));
      case 'member_expr':
        return exprMust(e.object, aliases, stack);
      case 'array_literal': {
        let out = new Set<string>();
        for (const el of e.elements) out = union(out, exprMust(el, aliases, stack));
        return out;
      }
      default:
        return new Set();
    }
  };

  /**
   * The parameters checked at the end of `stmts`, or `null` when every path
   * through `stmts` returns first. Each `return` records its own checked set
   * in `exits`.
   */
  function walk(
    stmts: readonly Statement[],
    doneIn: Set<string>,
    aliases: Aliases,
    stack: ReadonlySet<string>,
    exits: Set<string>[],
  ): Set<string> | null {
    let done = new Set(doneIn);
    for (const st of stmts) {
      switch (st.kind) {
        case 'variable_decl': {
          done = union(done, exprMust(st.init, aliases, stack));
          const origin = resolve(st.init, aliases);
          if (origin !== undefined) aliases.set(st.name, origin);
          else aliases.delete(st.name);
          break;
        }
        case 'assignment':
          done = union(done, exprMust(st.value, aliases, stack));
          break;
        case 'expression_statement':
          done = union(done, exprMust(st.expression, aliases, stack));
          break;
        case 'return_statement':
          exits.push(st.value ? union(done, exprMust(st.value, aliases, stack)) : done);
          return null;
        case 'if_statement': {
          done = union(done, exprMust(st.condition, aliases, stack));
          const thenDone = walk(st.then, done, new Map(aliases), stack, exits);
          const elseDone = walk(st.else ?? [], done, new Map(aliases), stack, exits);
          if (thenDone === null && elseDone === null) return null;
          done = thenDone === null ? elseDone! : elseDone === null ? thenDone : intersect(thenDone, elseDone);
          break;
        }
        case 'for_statement':
          // The body checks nothing for the code after the loop, but a
          // `return` inside it still ends a path.
          walk(st.body, done, new Map(aliases), stack, exits);
          break;
        default:
          break;
      }
    }
    return done;
  }

  const errors: CompilerDiagnostic[] = [];
  for (const m of contract.methods) {
    if (m.visibility !== 'public') continue;
    const tracked = m.params.filter((p) => isPreimageType(p.type)).map((p) => p.name);
    if (tracked.length === 0) continue;
    reassigned = collectReassigned(m.body);
    const exits: Set<string>[] = [];
    const fall = walk(m.body, new Set(), new Map(tracked.map((n) => [n, n])), new Set([m.name]), exits);
    if (fall !== null) exits.push(fall);
    const done = exits.reduce(intersect);
    for (const name of tracked) {
      if (!done.has(name)) {
        errors.push(makeDiagnostic(preimageNotCheckedMessage(m.name, name), 'error', m.sourceLocation));
      }
    }
  }
  return errors;
}

// ---------------------------------------------------------------------------
// D14: a preimage extractor reads only a CHECKED preimage
// ---------------------------------------------------------------------------

/** The builtins that read a field out of a sighash preimage (argument 1). */
export const PREIMAGE_EXTRACTORS: ReadonlySet<string> = new Set([
  'extractVersion', 'extractHashPrevouts', 'extractHashSequence', 'extractOutpoint',
  'extractInputIndex', 'extractScriptCode', 'extractAmount', 'extractSequence',
  'extractOutputHash', 'extractOutputs', 'extractLocktime', 'extractSigHashType',
]);

/** The diagnostic every tier shares; `fn` is the extractor or private method. */
export function uncheckedPreimageArgMessage(fn: string): string {
  return (
    `${fn}() needs a checked SigHashPreimage: its argument must be a SigHashPreimage parameter ` +
    `(one a public method must assert with checkPreimage()) or the implicit txPreimage of a ` +
    `StatefulSmartContract; any other value is not bound to the spending transaction, so every ` +
    `field an extractor reads from it is unverified`
  );
}

/**
 * D14 (spec/type-system.md 4.3): the subtype rules let any ByteString stand
 * where a SigHashPreimage is expected, so typing the extractor's parameter
 * proves nothing. This is a provenance rule on top of GK-GAP-010 instead.
 * Inside a method, a "checked preimage" is:
 *   - a SigHashPreimage parameter of that method (a public method's is
 *     asserted on every path by checkPreimageCheckedOnEveryPath; a private
 *     method's is covered by the call-site rule below);
 *   - a local declared from a checked preimage (GK-010's alias rule), or
 *   - in a StatefulSmartContract, the implicit txPreimage (`this.txPreimage`,
 *     `ctx.txPreimage`), whose checkPreimage the compiler injects.
 * A name assigned anywhere in the method never counts, and nothing in a
 * constructor does. Every extractor's argument, and every argument passed to
 * a private method's SigHashPreimage parameter, must be a checked preimage;
 * anything else (a ByteString parameter or property, even one passed to
 * checkPreimage, a helper's return value, a ternary) is refused.
 */
function checkExtractorsReadCheckedPreimages(contract: ContractNode): CompilerDiagnostic[] {
  const privates = new Map<string, MethodNode>();
  for (const m of contract.methods) if (m.visibility !== 'public') privates.set(m.name, m);
  const implicitTxPreimage =
    contract.parentClass === 'StatefulSmartContract' &&
    !contract.properties.some((p) => p.name === 'txPreimage');
  const errors: CompilerDiagnostic[] = [];

  for (const m of contract.methods) {
    const isConstructor = m.name === 'constructor';
    const reassigned = collectReassignedNames(m.body);
    const ctxParams = new Set(
      m.params.filter((p) => p.type.kind === 'custom_type' && p.type.name === 'StatefulContext').map((p) => p.name),
    );
    const isChecked = (e: Expression, checked: ReadonlySet<string>): boolean => {
      if (e.kind === 'identifier') return checked.has(e.name) && !reassigned.has(e.name);
      // The implicit preimage only where no parameter of this method takes
      // its name (reserved-name rules refuse one; never rely on that alone).
      if (isConstructor || !implicitTxPreimage || m.params.some((p) => p.name === 'txPreimage')) return false;
      if (e.kind === 'property_access') return e.property === 'txPreimage';
      return (
        e.kind === 'member_expr' && e.property === 'txPreimage' &&
        e.object.kind === 'identifier' && ctxParams.has(e.object.name)
      );
    };

    const visitExpr = (e: Expression, checked: ReadonlySet<string>): void => {
      if (e.kind === 'call_expr') {
        if (e.callee.kind === 'identifier' && PREIMAGE_EXTRACTORS.has(e.callee.name)) {
          if (e.args[0] === undefined || !isChecked(e.args[0], checked)) {
            errors.push(makeDiagnostic(uncheckedPreimageArgMessage(e.callee.name), 'error', e.sourceLocation));
          }
        } else {
          const target = privateCallTarget(e.callee, privates);
          if (target) {
            const bad = target.params.some(
              (p, i) => isPreimageType(p.type) && (e.args[i] === undefined || !isChecked(e.args[i]!, checked)),
            );
            if (bad) errors.push(makeDiagnostic(uncheckedPreimageArgMessage(target.name), 'error', e.sourceLocation));
          }
        }
      }
      for (const child of childExpressions(e)) visitExpr(child, checked);
    };

    const visitStmts = (stmts: readonly Statement[], checkedIn: ReadonlySet<string>): void => {
      const checked = new Set(checkedIn);
      for (const st of stmts) {
        switch (st.kind) {
          case 'variable_decl':
            visitExpr(st.init, checked);
            if (!isConstructor && isChecked(st.init, checked) && !reassigned.has(st.name)) checked.add(st.name);
            else checked.delete(st.name);
            break;
          case 'assignment':
            visitExpr(st.target, checked);
            visitExpr(st.value, checked);
            break;
          case 'expression_statement':
            visitExpr(st.expression, checked);
            break;
          case 'return_statement':
            if (st.value) visitExpr(st.value, checked);
            break;
          case 'if_statement':
            visitExpr(st.condition, checked);
            visitStmts(st.then, checked);
            visitStmts(st.else ?? [], checked);
            break;
          case 'for_statement': {
            const loop = new Set(checked);
            visitExpr(st.init.init, loop);
            loop.delete(st.init.name);
            visitExpr(st.condition, loop);
            visitStmts([st.update], loop);
            visitStmts(st.body, loop);
            break;
          }
          default:
            break;
        }
      }
    };

    const initial = new Set<string>();
    if (!isConstructor) {
      for (const p of m.params) if (isPreimageType(p.type)) initial.add(p.name);
    }
    visitStmts(m.body, initial);
  }
  return errors;
}

/** The direct sub-expressions of `e`. */
function childExpressions(e: Expression): Expression[] {
  const out: Expression[] = [];
  for (const v of Object.values(e as unknown as Record<string, unknown>)) {
    if (Array.isArray(v)) {
      for (const x of v) if (isExpressionNode(x)) out.push(x);
    } else if (isExpressionNode(v)) {
      out.push(v);
    }
  }
  return out;
}

function isExpressionNode(v: unknown): v is Expression {
  return typeof v === 'object' && v !== null && typeof (v as { kind?: unknown }).kind === 'string' &&
    !(v as { kind: string }).kind.endsWith('_type');
}

// ---------------------------------------------------------------------------
// Type representation for the checker
// ---------------------------------------------------------------------------

/** Internal type representation (simplified string-based). */
type TType = string; // e.g., 'bigint', 'boolean', 'ByteString', 'Sig', 'void', etc.

const VOID: TType = 'void';
const BIGINT: TType = 'bigint';
const BOOLEAN: TType = 'boolean';
const BYTESTRING: TType = 'ByteString';
const STATEFUL_CONTEXT: TType = 'StatefulContext';

// ---------------------------------------------------------------------------
// Built-in function signatures
// ---------------------------------------------------------------------------

interface FuncSig {
  params: TType[];
  returnType: TType;
}

// N-398: builtins runar-lang exports and the Go tier implements, that this tier
// deliberately has no codegen for (proof-system families scoped to the Go tier
// by project policy, CLAUDE.md). Keyed by name, valued by the family named in
// the diagnostic; labels match Python's GO_ONLY_BUILTINS.
const GO_ONLY_BUILTINS: Map<string, string> = new Map([
  ['bn254Pairing',       'BN254 pairing'],
  ['bn254MultiPairing3', 'BN254 pairing'],
  ['bn254MultiPairing4', 'BN254 pairing'],
  // N-403: the remaining Go-only builtins, labels as in Python's GO_ONLY_BUILTINS
  // and Rust's go_only_builtin_family.
  ['verifySP1FRI',                        'SP1 FRI'],
  ['merkleRootPoseidon2KB',               'Poseidon2 Merkle'],
  ['assertGroth16WitnessAssisted',        'BN254 + Groth16'],
  ['assertGroth16WitnessAssistedWithMSM', 'BN254 + Groth16'],
  ['groth16PublicInput',                  'BN254 + Groth16'],
]);

const BUILTIN_FUNCTIONS: Map<string, FuncSig> = new Map([
  ['sha256',       { params: ['ByteString'], returnType: 'Sha256' }],
  ['ripemd160',    { params: ['ByteString'], returnType: 'Ripemd160' }],
  ['hash160',      { params: ['ByteString'], returnType: 'Ripemd160' }],
  ['hash256',      { params: ['ByteString'], returnType: 'Sha256' }],
  ['checkSig',     { params: ['Sig', 'PubKey'], returnType: 'boolean' }],
  ['checkMultiSig',{ params: ['Sig[]', 'PubKey[]'], returnType: 'boolean' }],
  ['assert',       { params: ['boolean'], returnType: 'void' }],
  ['len',          { params: ['ByteString'], returnType: 'bigint' }],
  ['cat',          { params: ['ByteString', 'ByteString'], returnType: 'ByteString' }],
  ['substr',       { params: ['ByteString', 'bigint', 'bigint'], returnType: 'ByteString' }],
  ['num2bin',      { params: ['bigint', 'bigint'], returnType: 'ByteString' }],
  ['bin2num',      { params: ['ByteString'], returnType: 'bigint' }],
  ['checkPreimage',{ params: ['SigHashPreimage'], returnType: 'boolean' }],
  ['verifyRabinSig', { params: ['ByteString', 'RabinSig', 'ByteString', 'RabinPubKey'], returnType: 'boolean' }],
  ['verifyWOTS',   { params: ['ByteString', 'ByteString', 'ByteString'], returnType: 'boolean' }],
  ['verifyWOTSPlus', { params: ['ByteString', 'ByteString', 'ByteString'], returnType: 'boolean' }],
  ['verifySLHDSA_SHA2_128s', { params: ['ByteString', 'ByteString', 'ByteString'], returnType: 'boolean' }],
  ['verifySLHDSA_SHA2_128f', { params: ['ByteString', 'ByteString', 'ByteString'], returnType: 'boolean' }],
  ['verifySLHDSA_SHA2_192s', { params: ['ByteString', 'ByteString', 'ByteString'], returnType: 'boolean' }],
  ['verifySLHDSA_SHA2_192f', { params: ['ByteString', 'ByteString', 'ByteString'], returnType: 'boolean' }],
  ['verifySLHDSA_SHA2_256s', { params: ['ByteString', 'ByteString', 'ByteString'], returnType: 'boolean' }],
  ['verifySLHDSA_SHA2_256f', { params: ['ByteString', 'ByteString', 'ByteString'], returnType: 'boolean' }],
  ['sha256Compress',  { params: ['ByteString', 'ByteString'], returnType: 'ByteString' }],
  ['sha256Finalize',  { params: ['ByteString', 'ByteString', 'bigint'], returnType: 'ByteString' }],
  ['blake3Compress',  { params: ['ByteString', 'ByteString'], returnType: 'ByteString' }],
  ['blake3Hash',      { params: ['ByteString'], returnType: 'ByteString' }],
  ['abs',          { params: ['bigint'], returnType: 'bigint' }],
  ['min',          { params: ['bigint', 'bigint'], returnType: 'bigint' }],
  ['max',          { params: ['bigint', 'bigint'], returnType: 'bigint' }],
  ['within',       { params: ['bigint', 'bigint', 'bigint'], returnType: 'boolean' }],
  ['safediv',      { params: ['bigint', 'bigint'], returnType: 'bigint' }],
  ['safemod',      { params: ['bigint', 'bigint'], returnType: 'bigint' }],
  ['clamp',        { params: ['bigint', 'bigint', 'bigint'], returnType: 'bigint' }],
  ['sign',         { params: ['bigint'], returnType: 'bigint' }],
  ['pow',          { params: ['bigint', 'bigint'], returnType: 'bigint' }],
  ['mulDiv',       { params: ['bigint', 'bigint', 'bigint'], returnType: 'bigint' }],
  ['percentOf',    { params: ['bigint', 'bigint'], returnType: 'bigint' }],
  ['sqrt',         { params: ['bigint'], returnType: 'bigint' }],
  ['gcd',          { params: ['bigint', 'bigint'], returnType: 'bigint' }],
  ['divmod',       { params: ['bigint', 'bigint'], returnType: 'bigint' }],
  ['log2',         { params: ['bigint'], returnType: 'bigint' }],
  ['bool',         { params: ['bigint'], returnType: 'boolean' }],
  ['split',        { params: ['ByteString', 'bigint'], returnType: 'ByteString' }],
  ['reverseBytes', { params: ['ByteString'], returnType: 'ByteString' }],
  ['left',         { params: ['ByteString', 'bigint'], returnType: 'ByteString' }],
  ['right',        { params: ['ByteString', 'bigint'], returnType: 'ByteString' }],
  ['int2str',      { params: ['bigint', 'bigint'], returnType: 'ByteString' }],
  ['toByteString', { params: ['ByteString'], returnType: 'ByteString' }],
  ['exit',         { params: ['boolean'], returnType: 'void' }],
  ['pack',         { params: ['bigint'], returnType: 'ByteString' }],
  ['unpack',       { params: ['ByteString'], returnType: 'bigint' }],

  // Elliptic curve operations (secp256k1)
  ['ecAdd',              { params: ['Point', 'Point'], returnType: 'Point' }],
  ['ecMul',              { params: ['Point', 'bigint'], returnType: 'Point' }],
  ['ecMulGen',           { params: ['bigint'], returnType: 'Point' }],
  ['ecNegate',           { params: ['Point'], returnType: 'Point' }],
  ['ecOnCurve',          { params: ['Point'], returnType: 'boolean' }],
  ['ecModReduce',        { params: ['bigint', 'bigint'], returnType: 'bigint' }],
  ['ecEncodeCompressed', { params: ['Point'], returnType: 'ByteString' }],
  ['ecMakePoint',        { params: ['bigint', 'bigint'], returnType: 'Point' }],
  ['ecPointX',           { params: ['Point'], returnType: 'bigint' }],
  ['ecPointY',           { params: ['Point'], returnType: 'bigint' }],

  // Elliptic curve operations (P-256 / NIST P-256 / secp256r1)
  ['p256Add',              { params: ['P256Point', 'P256Point'], returnType: 'P256Point' }],
  ['p256Mul',              { params: ['P256Point', 'bigint'], returnType: 'P256Point' }],
  ['p256MulGen',           { params: ['bigint'], returnType: 'P256Point' }],
  ['p256Negate',           { params: ['P256Point'], returnType: 'P256Point' }],
  ['p256OnCurve',          { params: ['P256Point'], returnType: 'boolean' }],
  ['p256EncodeCompressed', { params: ['P256Point'], returnType: 'ByteString' }],
  ['verifyECDSA_P256',     { params: ['ByteString', 'ByteString', 'ByteString'], returnType: 'boolean' }],

  // Elliptic curve operations (P-384 / NIST P-384 / secp384r1)
  ['p384Add',              { params: ['P384Point', 'P384Point'], returnType: 'P384Point' }],
  ['p384Mul',              { params: ['P384Point', 'bigint'], returnType: 'P384Point' }],
  ['p384MulGen',           { params: ['bigint'], returnType: 'P384Point' }],
  ['p384Negate',           { params: ['P384Point'], returnType: 'P384Point' }],
  ['p384OnCurve',          { params: ['P384Point'], returnType: 'boolean' }],
  ['p384EncodeCompressed', { params: ['P384Point'], returnType: 'ByteString' }],
  ['verifyECDSA_P384',     { params: ['ByteString', 'ByteString', 'ByteString'], returnType: 'boolean' }],

  // Baby Bear field arithmetic (p = 2013265921)
  ['bbFieldAdd',         { params: ['bigint', 'bigint'], returnType: 'bigint' }],
  ['bbFieldSub',         { params: ['bigint', 'bigint'], returnType: 'bigint' }],
  ['bbFieldMul',         { params: ['bigint', 'bigint'], returnType: 'bigint' }],
  ['bbFieldInv',         { params: ['bigint'], returnType: 'bigint' }],

  // Baby Bear quartic extension field (W = 11)
  ['bbExt4Mul0',         { params: ['bigint', 'bigint', 'bigint', 'bigint', 'bigint', 'bigint', 'bigint', 'bigint'], returnType: 'bigint' }],
  ['bbExt4Mul1',         { params: ['bigint', 'bigint', 'bigint', 'bigint', 'bigint', 'bigint', 'bigint', 'bigint'], returnType: 'bigint' }],
  ['bbExt4Mul2',         { params: ['bigint', 'bigint', 'bigint', 'bigint', 'bigint', 'bigint', 'bigint', 'bigint'], returnType: 'bigint' }],
  ['bbExt4Mul3',         { params: ['bigint', 'bigint', 'bigint', 'bigint', 'bigint', 'bigint', 'bigint', 'bigint'], returnType: 'bigint' }],
  ['bbExt4Inv0',         { params: ['bigint', 'bigint', 'bigint', 'bigint'], returnType: 'bigint' }],
  ['bbExt4Inv1',         { params: ['bigint', 'bigint', 'bigint', 'bigint'], returnType: 'bigint' }],
  ['bbExt4Inv2',         { params: ['bigint', 'bigint', 'bigint', 'bigint'], returnType: 'bigint' }],
  ['bbExt4Inv3',         { params: ['bigint', 'bigint', 'bigint', 'bigint'], returnType: 'bigint' }],

  // KoalaBear field arithmetic (p = 2130706433)
  ['kbFieldAdd',         { params: ['bigint', 'bigint'], returnType: 'bigint' }],
  ['kbFieldSub',         { params: ['bigint', 'bigint'], returnType: 'bigint' }],
  ['kbFieldMul',         { params: ['bigint', 'bigint'], returnType: 'bigint' }],
  ['kbFieldInv',         { params: ['bigint'], returnType: 'bigint' }],

  // KoalaBear quartic extension field (W = 3)
  ['kbExt4Mul0',         { params: ['bigint', 'bigint', 'bigint', 'bigint', 'bigint', 'bigint', 'bigint', 'bigint'], returnType: 'bigint' }],
  ['kbExt4Mul1',         { params: ['bigint', 'bigint', 'bigint', 'bigint', 'bigint', 'bigint', 'bigint', 'bigint'], returnType: 'bigint' }],
  ['kbExt4Mul2',         { params: ['bigint', 'bigint', 'bigint', 'bigint', 'bigint', 'bigint', 'bigint', 'bigint'], returnType: 'bigint' }],
  ['kbExt4Mul3',         { params: ['bigint', 'bigint', 'bigint', 'bigint', 'bigint', 'bigint', 'bigint', 'bigint'], returnType: 'bigint' }],
  ['kbExt4Inv0',         { params: ['bigint', 'bigint', 'bigint', 'bigint'], returnType: 'bigint' }],
  ['kbExt4Inv1',         { params: ['bigint', 'bigint', 'bigint', 'bigint'], returnType: 'bigint' }],
  ['kbExt4Inv2',         { params: ['bigint', 'bigint', 'bigint', 'bigint'], returnType: 'bigint' }],
  ['kbExt4Inv3',         { params: ['bigint', 'bigint', 'bigint', 'bigint'], returnType: 'bigint' }],

  // BN254 field arithmetic (p = 21888...8583)
  ['bn254FieldAdd',      { params: ['bigint', 'bigint'], returnType: 'bigint' }],
  ['bn254FieldSub',      { params: ['bigint', 'bigint'], returnType: 'bigint' }],
  ['bn254FieldMul',      { params: ['bigint', 'bigint'], returnType: 'bigint' }],
  ['bn254FieldInv',      { params: ['bigint'], returnType: 'bigint' }],
  ['bn254FieldNeg',      { params: ['bigint'], returnType: 'bigint' }],

  // BN254 G1 curve operations
  ['bn254G1Add',         { params: ['Point', 'Point'], returnType: 'Point' }],
  ['bn254G1ScalarMul',   { params: ['Point', 'bigint'], returnType: 'Point' }],
  ['bn254G1Negate',      { params: ['Point'], returnType: 'Point' }],
  ['bn254G1OnCurve',     { params: ['Point'], returnType: 'boolean' }],

  // Merkle proof verification
  ['merkleRootSha256',   { params: ['ByteString', 'ByteString', 'bigint', 'bigint'], returnType: 'ByteString' }],
  ['merkleRootHash256',  { params: ['ByteString', 'ByteString', 'bigint', 'bigint'], returnType: 'ByteString' }],

  // Preimage extractors — numeric fields return bigint, byte fields return ByteString/Sha256
  ['extractVersion',       { params: ['SigHashPreimage'], returnType: 'bigint' }],
  ['extractHashPrevouts',  { params: ['SigHashPreimage'], returnType: 'Sha256' }],
  ['extractHashSequence',  { params: ['SigHashPreimage'], returnType: 'Sha256' }],
  ['extractOutpoint',      { params: ['SigHashPreimage'], returnType: 'ByteString' }],
  ['extractInputIndex',    { params: ['SigHashPreimage'], returnType: 'bigint' }],
  ['extractScriptCode',    { params: ['SigHashPreimage'], returnType: 'ByteString' }],
  ['extractAmount',        { params: ['SigHashPreimage'], returnType: 'bigint' }],
  ['extractSequence',      { params: ['SigHashPreimage'], returnType: 'bigint' }],
  ['extractOutputHash',    { params: ['SigHashPreimage'], returnType: 'Sha256' }],
  ['extractOutputs',       { params: ['SigHashPreimage'], returnType: 'Sha256' }],
  ['extractLocktime',      { params: ['SigHashPreimage'], returnType: 'bigint' }],
  ['extractSigHashType',   { params: ['SigHashPreimage'], returnType: 'bigint' }],
  ['buildChangeOutput',    { params: ['ByteString', 'bigint'], returnType: 'ByteString' }],
  // Intent sub-covenant intrinsics (BSVM Phase 13). Witness-bridge wrappers
  // that compile down to standard primitives + auto-injected method params.
  // See docs/cross-covenant-pattern.md.
  //
  // First arg of extractPrevOutputScript / requireOutputP2PKH MUST be an
  // integer literal — enforced as a special case in checkCallArgs.
  ['extractPrevOutputScript', { params: ['bigint', 'ByteString'], returnType: 'ByteString' }],
  ['requireOutputP2PKH',      { params: ['bigint', 'ByteString', 'bigint'], returnType: 'void' }],
  ['currentBlockHeight',      { params: [], returnType: 'bigint' }],
  // F-024 (R14): read-only view of the auto-injected `_newAmount` — the
  // satoshis of the default single-output state continuation.
  ['continuationAmount',      { params: [], returnType: 'bigint' }],
]);

// ---------------------------------------------------------------------------
// Known global constants (e.g., EC constants, SigHash namespace)
// ---------------------------------------------------------------------------

const KNOWN_GLOBALS: Map<string, TType> = new Map([
  ['SigHash', '<namespace>'], // SigHash.ALL, SigHash.FORKID, etc.
  ['EC_P', 'bigint'],         // secp256k1 field prime
  ['EC_N', 'bigint'],         // secp256k1 group order
  ['EC_G', 'Point'],          // secp256k1 generator point
]);

// ---------------------------------------------------------------------------
// Subtyping: Domain types that are subtypes of ByteString
// ---------------------------------------------------------------------------

/**
 * ByteString subtypes -- these types are all represented as byte strings
 * on the stack and can be passed where ByteString is expected.
 */
const BYTESTRING_SUBTYPES = new Set<TType>([
  'ByteString', 'PubKey', 'Sig', 'Sha256', 'Ripemd160',
  'Addr', 'SigHashPreimage', 'Point', 'P256Point', 'P384Point',
]);

/**
 * Bigint subtypes -- types that are represented as integers on the stack.
 */
const BIGINT_SUBTYPES = new Set<TType>([
  'bigint', 'RabinSig', 'RabinPubKey',
]);

/**
 * Is `t` a member of the ByteString family — i.e. does a value of this type
 * sit on the stack as a BYTE STRING rather than as a script NUMBER?
 *
 * N-076: this predicate is the single source of truth for that question, and
 * `04-anf-lower.ts` consults it rather than keeping a second copy of the list.
 * The two lists had already drifted: the lowerer's copy carried `RabinSig` and
 * `RabinPubKey`, which are `BIGINT_SUBTYPES` here, so `===` on a Rabin value
 * was annotated `bytes` and `+` on one lowered to OP_CAT.
 *
 * Anything NOT in this family is numeric: compared with OP_NUMEQUAL, added
 * with OP_ADD. Getting it backwards is a correctness defect in both
 * directions — OP_EQUAL on a number is over-strict (rejects a valid witness
 * that encodes the same value with different bytes), OP_NUMEQUAL on a hash is
 * under-strict (a trailing high-order zero compares equal), and OP_CAT where
 * OP_ADD belongs is a plain miscompile.
 */
export function isByteStringFamilyType(t: string): boolean {
  return BYTESTRING_SUBTYPES.has(t as TType);
}

/**
 * Is `t` a member of the bigint family — a value that sits on the stack as a
 * script NUMBER? The counterpart of `isByteStringFamilyType`, exported for the
 * same reason: 03b-expand-fixed-arrays needs the question answered and must
 * not keep a second copy of the list (N-133).
 */
export function isBigintFamilyType(t: string): boolean {
  return BIGINT_SUBTYPES.has(t as TType);
}

/**
 * Does the builtin `name` return a ByteString-family value?
 *
 * N-347: `04-anf-lower.ts` answers "is `f(x)` a byte string?" from this, i.e.
 * from the `returnType` column of BUILTIN_FUNCTIONS, instead of keeping its own
 * hand-written list. That list drifted twice (N-054, N-345) and was still
 * missing merkleRootSha256 / merkleRootHash256 / bn254G1Add / bn254G1Negate /
 * bn254G1ScalarMul, so `f(a) === f(b)` on them compiled to OP_NUMEQUAL.
 */
export function isByteReturningBuiltin(name: string): boolean {
  const sig = BUILTIN_FUNCTIONS.get(name);
  return sig !== undefined && BYTESTRING_SUBTYPES.has(sig.returnType);
}

function isSubtype(actual: TType, expected: TType): boolean {
  if (actual === expected) return true;

  // <inferred> and <unknown> are compatible with anything
  if (actual === '<inferred>' || actual === '<unknown>') return true;
  if (expected === '<inferred>' || expected === '<unknown>') return true;

  // ByteString subtypes
  if (expected === 'ByteString' && BYTESTRING_SUBTYPES.has(actual)) return true;
  if (actual === 'ByteString' && BYTESTRING_SUBTYPES.has(expected)) return true;

  // Both in the ByteString family -> compatible (e.g. Addr and Ripemd160)
  if (BYTESTRING_SUBTYPES.has(actual) && BYTESTRING_SUBTYPES.has(expected)) return true;

  // bigint subtypes
  if (expected === 'bigint' && BIGINT_SUBTYPES.has(actual)) return true;
  if (actual === 'bigint' && BIGINT_SUBTYPES.has(expected)) return true;

  // Both in the bigint family -> compatible
  if (BIGINT_SUBTYPES.has(actual) && BIGINT_SUBTYPES.has(expected)) return true;

  // Array subtyping for checkMultiSig
  if (expected.endsWith('[]') && actual.endsWith('[]')) {
    return isSubtype(actual.slice(0, -2), expected.slice(0, -2));
  }

  return false;
}

function isBigintFamily(t: TType): boolean {
  return BIGINT_SUBTYPES.has(t);
}

function isByteFamily(t: TType): boolean {
  return BYTESTRING_SUBTYPES.has(t);
}

function isStatefulContextType(t: TType): boolean {
  return t === STATEFUL_CONTEXT;
}

/** One emitted state slot: what the continuation actually carries. */
interface StateSlot {
  name: string;
  type: TypeNode;
}

/**
 * The mutable state as `addOutput` sees it: one slot per value the state
 * continuation carries, which is NOT one per declared property.
 *
 * N-107. `expandFixedArrays` (pass 3b) runs immediately after this one and
 * splits `board: FixedArray<bigint, 3>` into `board__0 .. board__2`, so a
 * contract declaring `board` and `n` emits FOUR state values, not two.
 * `addOutput(satoshis, ...values)` is positional against the EMITTED values,
 * so counting declared properties answers the wrong question: the reference
 * rule refused `addOutput(1000n, board[0], board[1], board[2], n)` — the only
 * shape that lowers — with "expects 3 argument(s) ... got 5", and demanded
 * `addOutput(1000n, board, n)` instead, which type-checked and then died in
 * stack lowering because `board` has no stack slot of its own. There was no
 * accepted way to call addOutput from a contract with FixedArray state.
 *
 * Five of the six ports dodged this by scoping the rule out of FixedArray
 * contracts entirely, which meant they ACCEPTED a wrong-arity call and emitted
 * a continuation that disagreed with the contract's own state. Java got the
 * count right only because it ran the expansion BEFORE the typechecker
 * (N-106) — the same root cause, seen from the other side.
 *
 * The flattening mirrors `03b-expand-fixed-arrays.ts`'s `buildArrayMeta`
 * exactly, nesting and `__<i>` naming included, so the slot names in a
 * diagnostic are the synthetic property names the next pass will create.
 */
function expandedStateSlots(properties: PropertyNode[]): StateSlot[] {
  const slots: StateSlot[] = [];
  const push = (name: string, type: TypeNode): void => {
    // `length <= 0` is already a parse/validate error; keeping the property
    // whole here means the arity diagnostic never fires on a contract that is
    // going to be rejected anyway for a better reason.
    if (type.kind === 'fixed_array_type' && type.length > 0) {
      for (let i = 0; i < type.length; i++) push(`${name}__${i}`, type.element);
      return;
    }
    slots.push({ name, type });
  };
  for (const p of properties) {
    if (!p.readonly) push(p.name, p.type);
  }
  return slots;
}

function flattenAddOutputArgs(args: Expression[]): Expression[] {
  if (args.length === 2 && args[1]?.kind === 'array_literal') {
    return [args[0]!, ...args[1].elements];
  }
  return args;
}

// ---------------------------------------------------------------------------
// Type environment
// ---------------------------------------------------------------------------

// A pass types the locals assigned so far, so only a copy that comes before
// the assignment costs another. The cap keeps checking linear in source size.
const MAX_TYPING_PASSES = 16;

class TypeEnv {
  private scopes: Map<string, TType>[] = [];
  /** Per scope: each empty-array local's declaration ordinal. */
  private ordinals: Map<string, number>[] = [];
  private nextOrdinal = 0;

  /** `learned` maps an ordinal to the element type a later assignment gave. */
  constructor(private readonly learned: Map<number, TType> = new Map()) {
    this.pushScope();
  }

  /**
   * A declaration with no annotation. An empty array takes the type an earlier
   * pass saw assigned to it. Every declaration takes an ordinal, so that what
   * one initializer types as does not renumber the others.
   */
  declare(name: string, initType: TType): void {
    const ordinal = this.nextOrdinal++;
    if (initType !== '<unknown>[]') {
      this.define(name, initType);
      return;
    }
    this.define(name, this.learned.get(ordinal) ?? initType);
    this.ordinals[this.ordinals.length - 1]!.set(name, ordinal);
  }

  pushScope(): void {
    this.scopes.push(new Map());
    this.ordinals.push(new Map());
  }

  popScope(): void {
    this.scopes.pop();
    this.ordinals.pop();
  }

  define(name: string, type: TType): void {
    const top = this.scopes[this.scopes.length - 1]!;
    top.set(name, type);
    this.ordinals[this.ordinals.length - 1]!.delete(name);
  }

  lookup(name: string): TType | undefined {
    for (let i = this.scopes.length - 1; i >= 0; i--) {
      const t = this.scopes[i]!.get(name);
      if (t !== undefined) return t;
    }
    return undefined;
  }

  /** Retype `name` in the scope that binds it. */
  update(name: string, type: TType): void {
    const i = this.scopeIndexOf(name);
    this.scopes[i]?.set(name, type);
    const ordinal = this.ordinals[i]?.get(name);
    if (ordinal !== undefined) this.learned.set(ordinal, type);
  }

  /** Index of the innermost scope that binds `name`, or -1 if none does. */
  scopeIndexOf(name: string): number {
    for (let i = this.scopes.length - 1; i >= 0; i--) {
      if (this.scopes[i]!.has(name)) return i;
    }
    return -1;
  }

  /** Index the next `pushScope()` will occupy. */
  get depth(): number {
    return this.scopes.length;
  }
}

// ---------------------------------------------------------------------------
// Affine types: values that can be consumed at most once
// ---------------------------------------------------------------------------

const AFFINE_TYPES = new Set<TType>(['Sig', 'SigHashPreimage']);

/**
 * Maps consuming function names to the parameter indices that consume
 * affine values.  For example, `checkSig` consumes parameter 0 (Sig).
 */
const CONSUMING_FUNCTIONS: Record<string, number[]> = {
  'checkSig':      [0],   // first param (Sig) is consumed
  'checkMultiSig': [0],   // first param (Sig[]) is consumed
  'checkPreimage': [0],   // first param (SigHashPreimage) is consumed
};

/**
 * N-109 / N-288: what a contract method consumes when it is called (it is
 * inlined): the indices of its affine parameters, and the `prop:<name>` origin
 * keys of the affine properties it consumes.
 */
interface MethodConsumption {
  params: number[];
  props: string[];
}

/** F-0034: the one diagnostic every tier emits for a write to a non-lvalue. */
const INVALID_ASSIGNMENT_TARGET =
  'Invalid assignment target: only a local variable, a parameter, a contract property ' +
  'or an element of a FixedArray property can be assigned.';

// ---------------------------------------------------------------------------
// Type checker
// ---------------------------------------------------------------------------

class TypeChecker {
  private readonly contract: ContractNode;
  private readonly errors: CompilerDiagnostic[];
  private readonly propTypes: Map<string, TType>;
  private readonly methodSigs: Map<string, FuncSig>;

  /**
   * Tracks affine values consumed within the current method /
   * constructor. Each entry is a canonical *origin key*, not a
   * variable name: a parameter is keyed by its name, a property
   * access by `prop:<name>`. Aliases (`const again: Sig = sig;`)
   * resolve to the original parameter's origin via `affineAliases`.
   * 2026-04-30 audit finding F6 — without origin tracking the
   * compiler accepted both `checkSig(sig, pk); checkSig(again, pk)`
   * and `checkSig(this.sig, pk); checkSig(this.sig, pk)`.
   */
  private consumedValues: Set<string> = new Set();

  /**
   * Maps a local variable name to the affine origin keys it aliases.
   * Populated when a `variable_decl` of an affine-typed identifier or
   * property access is encountered, and (F-0129) when any local's
   * initializer carries affine origins: `const b: ByteString = sig`,
   * `const s = c ? sig : sig2`, `const sigs = [sig, sig2]`. A key may
   * repeat (an array literal naming one Sig twice).
   */
  private affineAliases: Map<string, string[]> = new Map();

  /**
   * F-110: for every enclosing loop that may run two or more times, the env
   * scope index its init/body bindings live at (innermost last). A bounded
   * loop is unrolled `count` times, so consuming an affine value bound below
   * the innermost such index is a consumption per iteration.
   */
  private repeatingLoopScopes: number[] = [];

  /**
   * N-109: for every contract method, the indices of the parameters it
   * consumes (directly or through further helper calls). Private helpers are
   * inlined, so a call consumes the arguments at those positions exactly as a
   * direct `checkSig`/`checkPreimage` would. N-288: also the property origin
   * keys (`prop:<name>`) it consumes, which a call consumes in the caller.
   * Computed once, by a fixpoint over scratch checkers that share this map
   * (see `consumedParamSummary`).
   */
  private consumedParams: Map<string, MethodConsumption> | null;

  /** Lazily computed side-effect summary (follows private helpers). */
  private sideEffects: SideEffectSummary | null = null;

  private methodEffects(name: string): MethodEffects {
    if (this.sideEffects === null) this.sideEffects = computeSideEffectSummary(this.contract);
    const effects = this.sideEffects.get(name);
    if (!effects) throw new Error(`side-effect summary has no entry for method '${name}'`);
    return effects;
  }

  constructor(
    contract: ContractNode,
    errors: CompilerDiagnostic[],
    consumedParams: Map<string, MethodConsumption> | null = null,
  ) {
    this.contract = contract;
    this.errors = errors;
    this.consumedParams = consumedParams;

    // Build property type map
    this.propTypes = new Map();
    for (const prop of contract.properties) {
      this.propTypes.set(prop.name, typeNodeToTType(prop.type));
    }

    // For StatefulSmartContract, add the implicit txPreimage property
    if (contract.parentClass === 'StatefulSmartContract') {
      this.propTypes.set('txPreimage', 'SigHashPreimage');
    }

    // Build method signature map (for this.method() calls)
    this.methodSigs = new Map();
    for (const method of contract.methods) {
      const params = method.params.map(p => typeNodeToTType(p.type));
      if (method.visibility === 'public') {
        this.methodSigs.set(method.name, { params, returnType: VOID });
      } else {
        // D12 FE-F4: resolved on first use (the declared type, else inferred
        // from the body with the full environment), so a helper defined
        // after its caller is still typed.
        const self = this;
        this.methodSigs.set(method.name, {
          params,
          get returnType(): TType { return self.methodReturnType(method); },
        });
      }
    }
  }

  /**
   * D12 FE-F4: what a call of private method `method` evaluates to.
   *
   * A declared return type is authoritative (`checkStatement` enforces it on
   * every `return`). Without one (Ruby has no syntax for it; TypeScript may
   * omit it) the body is type-checked by a scratch checker with the real
   * parameter environment and the types of its `return` values are unified.
   * Values that do not unify, and a helper reached again while its own type
   * is being inferred, are `<unknown>`: every operator whose lowering depends
   * on the type then refuses to compile instead of guessing.
   */
  methodReturnType(method: MethodNode): TType {
    if (method.returnType) return typeNodeToTType(method.returnType);
    let memo = INFERRED_RETURN_TYPES.get(this.contract);
    if (!memo) {
      memo = new Map();
      INFERRED_RETURN_TYPES.set(this.contract, memo);
    }
    const known = memo.get(method);
    if (known !== undefined) return known;
    memo.set(method, '<unknown>'); // recursion guard; 02-validate refuses recursion
    // D12 FE-F4: an inference scratch checker's diagnostics are discarded, so it does no affine-consumption bookkeeping (an empty summary): computing the consumption summary from inside an inference would read the in-progress recursion guard of the helper being inferred and memoize '<unknown>' for its callers.
    const scratch = new TypeChecker(this.contract, [], new Map());
    scratch.returnTypeSink = [];
    scratch.checkMethod(method);
    const inferred = unifyReturnTypes(scratch.returnTypeSink);
    memo.set(method, inferred);
    return inferred;
  }

  /** Types of the `return` values seen while checking (FE-F4 inference). */
  private returnTypeSink: TType[] | null = null;

  /** Types of the `return` values of the method being checked (FE-F4). */
  private currentReturnTypes: TType[] = [];

  /** The declared return type of the method being checked, if any (FE-F4). */
  private currentMethod: MethodNode | null = null;

  /**
   * N-234: a scalar property initializer whose literal type does not match
   * the declared property type compiled without complaint on every tier
   * (`readonly x: bigint = toByteString('ab')` emitted a locking script that
   * pushes a byte string where the contract's own arithmetic expects a
   * script NUMBER — a different program from the one the author wrote).
   *
   * 02-validate only checks that an initializer IS a literal (of any of the
   * three literal families), never that it is a literal OF THE DECLARED
   * TYPE. `FixedArray` properties are skipped here: their element-type check
   * already lives in 03b-expand-fixed-arrays (N-133), which runs on the
   * expanded array elements, not the whole-array initializer this pass sees.
   */
  checkPropertyInitializers(): void {
    for (const prop of this.contract.properties) {
      if (prop.initializer === undefined) continue;
      if (prop.type.kind === 'fixed_array_type') continue;
      const initType = inferExprTypeStatic(prop.initializer);
      if (initType === '<unknown>') continue;
      const declaredType = typeNodeToTType(prop.type);
      if (!isSubtype(initType, declaredType)) {
        this.errors.push(makeDiagnostic(
          `Type '${initType}' is not assignable to type '${declaredType}'`,
          'error',
          prop.sourceLocation,
        ));
      }
    }
  }

  checkConstructor(): void {
    const ctor = this.contract.constructor;
    const env = new TypeEnv();

    // Reset affine tracking for this scope
    this.consumedValues = new Set();
    this.affineAliases = new Map();

    // Add constructor params to env
    for (const param of ctor.params) {
      env.define(param.name, typeNodeToTType(param.type));
    }

    // Add properties to env (since constructor assigns them)
    for (const prop of this.contract.properties) {
      env.define(prop.name, typeNodeToTType(prop.type));
    }

    this.currentMethod = null;
    this.checkStatements(ctor.body, env, ctor.sourceLocation);
  }

  // `let p = []` takes its element type from a later assignment. A use may
  // come before that assignment in the text and after it at run time (a loop),
  // so the body is checked again with the types the pass learned, until it
  // learns none. Loops are not re-checked on their own: that is exponential
  // in their nesting depth.
  private checkMethodBody(method: MethodNode): void {
    const learned = new Map<number, TType>();
    const errorCount = this.errors.length;
    const sinkCount = this.returnTypeSink?.length ?? 0;
    for (let pass = 1; ; pass++) {
      const known = learned.size;
      const env = new TypeEnv(learned);

      // Reset affine tracking for this method
      this.consumedValues = new Set();
      this.affineAliases = new Map();

      // Add method params to env
      for (const param of method.params) {
        env.define(param.name, typeNodeToTType(param.type));
      }

      this.currentReturnTypes = [];
      this.checkStatements(method.body, env, method.sourceLocation);
      if (learned.size === known) return;
      if (pass === MAX_TYPING_PASSES) {
        this.errors.push(makeDiagnostic(
          `Method '${method.name}': too many empty arrays are copied before they are assigned; assign each before it is copied`,
          'error',
          method.sourceLocation,
        ));
        return;
      }
      this.errors.length = errorCount;
      if (this.returnTypeSink) this.returnTypeSink.length = sinkCount;
    }
  }

  checkMethod(method: MethodNode): void {
    this.currentMethod = method;
    this.checkMethodBody(method);

    // D12 FE-F4: an undeclared private return type is inferred by unifying the
    // returned values. Values that do not unify used to be typed by the FIRST
    // return (so `if (c) return 1n; return true;` was a bigint); now the call
    // would be `<unknown>`, which `assert` / `if` still accept. Refuse it here.
    if (method.visibility === 'private' && !method.returnType) {
      const seen = this.currentReturnTypes;
      if (seen.length > 0 && !seen.includes('<unknown>') && unifyReturnTypes(seen) === '<unknown>') {
        this.errors.push(makeDiagnostic(
          incompatibleReturnTypesMessage(method.name, [...new Set(seen)]),
          'error',
          method.sourceLocation,
        ));
      }
    }

    // N-511: a private method that declares a non-void return type, or that
    // declares none but returns a non-void value on some path, must return a
    // value on every path (rule: `returnsOnEveryPath`).
    if (method.visibility === 'private') {
      const declared = method.returnType ? typeNodeToTType(method.returnType) : null;
      const missing = hasBareReturn(method.body) || !returnsOnEveryPath(method.body);
      if (declared !== null && declared !== 'void' && missing) {
        this.errors.push(makeDiagnostic(
          missingReturnMessage(method.name, declared),
          'error',
          method.sourceLocation,
        ));
      } else if (declared === null && this.currentReturnTypes.some((t) => t !== 'void') && missing) {
        this.errors.push(makeDiagnostic(
          undeclaredMissingReturnMessage(method.name),
          'error',
          method.sourceLocation,
        ));
      }
    }

    // F-0040: in a private method, a `return` must be in tail position.
    if (method.visibility === 'private') {
      for (const ret of nonTailReturns(method.body)) {
        this.errors.push(makeDiagnostic(
          nonTailReturnMessage(method.name),
          'error',
          ret.sourceLocation ?? method.sourceLocation,
        ));
      }
    }

    // F-075: every guard below reads the method's effects from the shared
    // side-effect summary, which follows the private-helper call graph. That is
    // the same analysis ANF lowering uses to inject the continuation, and ANF
    // lowering inlines private helpers, so a body-local walk here let a
    // developer disable all three guards by moving the triggering call into a
    // helper while the continuation was still injected as if it were inline.
    const effects = this.methodEffects(method.name);

    // Crit-3 (BSVM Phase 13) — reject mixing requireOutputP2PKH() with
    // this.addDataOutput() in the same method (including its private
    // helpers). The intrinsic's
    // compile-time output-offset assumes a fixed 34-byte stride per output;
    // a preceding variable-length OP_RETURN output silently shifts the
    // OP_EQUALVERIFY target, letting the bond P2PKH route through an
    // unmatched index. v1 forbids the mix; v2 may relax with a
    // variable-stride decoder.
    const hasRequireP2PKH = effects.callsRequireOutputP2PKH;
    const hasAddDataOutput = effects.hasDataOutput;
    if (hasRequireP2PKH && hasAddDataOutput) {
      this.errors.push(makeDiagnostic(
        `method '${method.name}' mixes requireOutputP2PKH() with addDataOutput() — ` +
          `v1 of the intrinsic assumes a fixed 34-byte output stride and ` +
          `variable-length OP_RETURN outputs break the offset computation; ` +
          `split the addDataOutput call into a separate method`,
        'error',
        method.sourceLocation,
      ));
    }

    // Reject requireOutputP2PKH(0) in a method whose implicit single-output
    // state continuation ALSO claims output 0. A StatefulSmartContract method
    // that mutates state but uses no this.addOutput()/addRawOutput() re-creates
    // the contract's own (large codePart) script at output 0; requiring output
    // 0 to also be a 34-byte P2PKH is impossible (codePart >= 253 bytes forces a
    // 3-byte CompactSize length prefix, never the P2PKH template's 0x19), so the
    // contract is PERMANENTLY unspendable. The terminal case (no state mutation
    // -> no continuation) stays valid.
    //
    // R-300: "addOutput/addRawOutput layouts are left to the developer" used to
    // finish that sentence, and it was wrong — there is no layout the developer
    // can choose that makes the offsets work. `this.addOutput(...)` writes the
    // contract's continuation (codePart plus serialised state, hundreds of
    // bytes) at output 0, so `outputIndex * 34` lands INSIDE that script for
    // every index, and the assertion compares bytes from the middle of the
    // contract's own locking script against a P2PKH serialisation. No honest
    // spend satisfies it. `addRawOutput` is no better: its script length is a
    // runtime value, so the compiler cannot prove the stride either. Measured
    // before this guard existed — ts `success = true`, go `exit = 0` — see
    // conformance/negatives/N34-p2pkh-index-with-state-output.runar.ts.
    if (this.contract.parentClass === 'StatefulSmartContract') {
      if (hasRequireP2PKH && effects.hasStateOutput) {
        this.errors.push(makeDiagnostic(
          `method '${method.name}' mixes requireOutputP2PKH() with ` +
            `this.addOutput()/addRawOutput() — the intrinsic reads output i at byte ` +
            `offset i*34, which is only correct when every earlier output is exactly ` +
            `34 bytes, and a state-continuation output never is (codePart plus ` +
            `serialised state). The assertion would read bytes from the middle of the ` +
            `contract's own locking script, so the contract would be permanently ` +
            `unspendable. Assert the payment from a separate method that emits no ` +
            `output of its own`,
          'error',
          method.sourceLocation,
        ));
      }

      if (effects.requiresOutputP2PKHZero && effects.mutatesState && !effects.hasStateOutput) {
        this.errors.push(makeDiagnostic(
          `method '${method.name}' calls requireOutputP2PKH(0, ...) but also mutates state ` +
            `without this.addOutput()/addRawOutput() — the auto-injected single-output state ` +
            `continuation already claims output 0 (the contract's codePart), so output 0 cannot ` +
            `simultaneously be the required 34-byte P2PKH. This contract would be permanently ` +
            `unspendable. Assert the bond on a non-continuation output index, or make the method ` +
            `terminal (no state mutation)`,
          'error',
          method.sourceLocation,
        ));
      }

      // D18: a state write whose only declared outputs are raw ones is dropped
      // (see continuation-rules.ts). Same text as droppedContinuationMessage,
      // spelled out here so the R-101 extractor can read the template.
      const continuation = method.visibility === 'public' ? continuationVerdict(this.contract, method, effects) : undefined;
      if (continuation === 'dropped') {
        this.errors.push(makeDiagnostic(
          `method '${method.name}' writes contract state on a path that reaches no addOutput(): a method ` +
            `that declares its own outputs (addOutput/addRawOutput) gets no auto-injected continuation, ` +
            `so on that path the state write would be lost and the contract's satoshis would leave with ` +
            `the spend. Add this.addOutput(satoshis, ...) on every path that writes state, or stop ` +
            `writing state on a path meant to end the contract`,
          'error',
          method.sourceLocation,
        ));
      }
      // D27: a write after a path's last addOutput is dead on chain (see
      // continuation-rules.ts). Same text as deadStateWriteMessage, spelled out
      // here so the R-101 extractor can read the template.
      if (continuation === 'dead-write') {
        this.errors.push(makeDiagnostic(
          `method '${method.name}' writes contract state after the last addOutput() on a path: a method that declares its own ` +
            `outputs (addOutput/addRawOutput) commits only the values passed to its addOutput() calls, so on that path the ` +
            `write never reaches the chain and a caller that tracks the final state builds a continuation the script ` +
            `refuses. Pass the new value to addOutput(...) instead, or remove the write`,
          'error',
          method.sourceLocation,
        ));
      }
      // F-0163: an output that names no input (see continuation-rules.ts). Same
      // texts as unboundOutputMessage / aliasedOutputMessage, spelled out here
      // for the extractor.
      if (continuation === 'unbound-output') {
        this.errors.push(makeDiagnostic(
          `method '${method.name}' declares a raw or data output on a path that reaches no addOutput(): such an output does ` +
            `not name the input it pays for, so two UTXOs of the contract spent in one transaction would both be satisfied ` +
            `by ONE output and the other input's value would leave as anyone's change (twin-input theft). Pay out in a ` +
            `method under @sighash SINGLE|FORKID whose only output carries the full input value, or end the contract in a ` +
            `method that declares no outputs and checks a signature. Calling addOutput() on the path fixes it only in a ` +
            `contract that also has a method with a compiler-made continuation`,
          'error',
          method.sourceLocation,
        ));
      }
      if (continuation === 'aliased-output') {
        this.errors.push(makeDiagnostic(
          `method '${method.name}' pays out under SIGHASH_SINGLE, but method '${aliasingMethod(this.contract)}' declares a raw or data output under ` +
            `another sighash mode: two UTXOs of the contract spent in one transaction, one through each method, would both ` +
            `be satisfied by ONE such output and the other input's value would leave as anyone's change (twin-input theft). ` +
            `Put every method that declares a raw or data output under @sighash SINGLE|FORKID, or end the contract in a ` +
            `method that declares no outputs and checks a signature`,
          'error',
          method.sourceLocation,
        ));
      }
    }

    // D26: a lower-bound locktime gate needs an asserted domain pin on its path
    // (locktime-domain.ts), in stateless and stateful contracts alike. It sits
    // here, beside D18 / D27, so a contract's other typecheck errors (D14's
    // unchecked-preimage extractor among them) are still reported with it.
    // Same text as locktimeDomainMessage, spelled out here so the R-101
    // extractor can read the template.
    if (
      method.visibility === 'public' &&
      contractReadsLocktime(this.contract) &&
      hasUnpinnedLocktimeGate(this.contract, method)
    ) {
      this.errors.push(makeDiagnostic(
        `method '${method.name}' compares extractLocktime against a lower bound without pinning the locktime domain: ` +
          `consensus reads an nLockTime of 500000000 or more as a Unix timestamp, so on that path any such locktime ` +
          `passes a block-height gate at once. On every path that compares, assert(extractLocktime(preimage) < ` +
          `500000000n) for a block-height gate, or assert(extractLocktime(preimage) >= 500000000n) for a timestamp gate`,
        'error',
        method.sourceLocation,
      ));
    }

    // A bare super(...) is the base-constructor call in every lowerer, so a
    // method of that name never ran and its assert was dropped. Refused here and
    // not in pass 2, so that D26 above is still reported with it.
    if (method.name === 'super') {
      this.errors.push(makeDiagnostic(
        "a method cannot be named 'super': a bare super(...) call means the base constructor and would never run " +
          'the method, so the checks in it would be dropped. Rename the method',
        'error',
        method.sourceLocation,
      ));
    }

    // currentBlockHeight() pins itself below 500000000, so a timestamp-domain
    // lower bound on it can never pass (locktime-domain.ts). Same text as
    // currentBlockHeightTimestampMessage, spelled out for the R-101 extractor.
    if (comparesCurrentBlockHeightToTimestamp(method)) {
      this.errors.push(makeDiagnostic(
        `method '${method.name}' compares currentBlockHeight() against a Unix-timestamp bound: currentBlockHeight() asserts ` +
          `its value is below 500000000 (a block height), so this compare can never pass and an output gated on it ` +
          `could never be spent. Use extractLocktime(this.txPreimage) for a timestamp gate`,
        'error',
        method.sourceLocation,
      ));
    }
  }

  private checkStatements(
    stmts: Statement[],
    env: TypeEnv,
    _parentLoc: SourceLocation,
  ): void {
    for (const stmt of stmts) {
      this.checkStatement(stmt, env);
    }
  }

  /**
   * Location of the statement currently being checked (R-143).
   *
   * Expression nodes do not carry a `sourceLocation` in this tier — the
   * parsers never set one on `call_expr` / `binary_expr` / `member_expr` and
   * friends, which is R-142 — so a diagnostic raised from inside an expression
   * has nothing of its own to report. The enclosing STATEMENT does have one,
   * and statement granularity is the difference between "somewhere in your
   * contract" and "line 14". Closing R-142 sharpens these to the exact operand
   * without any change here, because every site reads
   * `<expr>.sourceLocation ?? this.currentStmtLoc`.
   */
  private currentStmtLoc: SourceLocation | undefined;

  /**
   * F-024 (R14): `continuationAmount()` is a read-only view of the
   * auto-injected `_newAmount`. Without this check an assignment to it would
   * lower as a plain read and silently drop the write.
   */
  private refuseContinuationAmountWrite(target: Expression, loc: SourceLocation | undefined): void {
    if (target.kind === 'call_expr' && target.callee.kind === 'identifier' && target.callee.name === 'continuationAmount') {
      // F-024 (R14): the one diagnostic every tier emits for this write.
      this.errors.push(makeDiagnostic('continuationAmount() is read-only and cannot be assigned', 'error', loc));
    }
  }

  /**
   * F-0030: a write whose target is a bare identifier that names no local and
   * no parameter but does name a contract property (`count = this.count + 1n`,
   * a forgotten `this.`). Reading such a name resolves to the property, so the
   * statement used to type as a property write, while ANF lowering bound a
   * fresh local and emitted no `update_prop`: the write and, when it was the
   * method's only one, the whole state continuation were dropped. A name that
   * is not a property either is refused by the identifier arm ("Undefined
   * variable"). `_` is the discard target of the Go / Rust / Zig surfaces.
   */
  private refuseBarePropertyWrite(target: Expression, env: TypeEnv, loc: SourceLocation | undefined): void {
    if (target.kind !== 'identifier' || target.name === '_') return;
    if (env.lookup(target.name) !== undefined || !this.propTypes.has(target.name)) return;
    this.errors.push(makeDiagnostic(
      `Assignment to undeclared variable '${target.name}': it is a contract property, not a local variable or parameter. ` +
        `Write the property with its qualified name (this.${target.name}).`,
      'error',
      loc,
    ));
  }

  /**
   * F-0034: a write (`=`, `op=`, `++`, `--`) whose target is not something
   * that can be written. ANF lowering writes exactly three target kinds: a
   * local or parameter (`identifier`), a contract property
   * (`property_access`) and a FixedArray property element (`index_access`,
   * whose root is checked by the validator). Every other target -- a ternary
   * (`(c ? this.a : this.b) = 5n`), an array pattern
   * (`[this.a, this.b] = [this.b, this.a]`), a call, an arithmetic
   * expression, a literal, a member chain -- was lowered as a READ of the
   * target, so the write and, when it was the method's only one, the whole
   * state continuation were dropped. `continuationAmount() = e` keeps its own
   * F-024 diagnostic.
   *
   * An index chain is an element only while it stays inside the root
   * property's declared FixedArray nesting: `this.arr[i][0n] = v` on a 1-D
   * `arr` indexes a bigint, which is not an lvalue, and was lowered as a read
   * the same way. Refused here when the root is a FixedArray property; any
   * other index root keeps the validator's N-002 diagnostic.
   */
  private refuseNonLvalueWrite(target: Expression, loc: SourceLocation | undefined): void {
    if (target.kind === 'index_access') {
      let depth = 0;
      let root: Expression = target;
      while (root.kind === 'index_access') { depth++; root = root.object; }
      if (root.kind !== 'property_access') return;
      let type = this.propTypes.get(root.property) ?? '';
      let nesting = 0;
      while (type.endsWith('[]')) { nesting++; type = type.slice(0, -2); }
      if (nesting === 0 || depth <= nesting) return;
      this.errors.push(makeDiagnostic(INVALID_ASSIGNMENT_TARGET, 'error', loc));
      return;
    }
    if (target.kind === 'identifier' || target.kind === 'property_access') return;
    if (target.kind === 'call_expr' && target.callee.kind === 'identifier' && target.callee.name === 'continuationAmount') return;
    this.errors.push(makeDiagnostic(INVALID_ASSIGNMENT_TARGET, 'error', loc));
  }

  private checkStatement(stmt: Statement, env: TypeEnv): void {
    this.currentStmtLoc = stmt.sourceLocation ?? this.currentStmtLoc;
    switch (stmt.kind) {
      case 'variable_decl': {
        const initType = this.inferExprType(stmt.init, env);
        if (stmt.type) {
          const declaredType = typeNodeToTType(stmt.type);
          if (!isSubtype(initType, declaredType)) {
            this.errors.push(makeDiagnostic(
              `Type '${initType}' is not assignable to type '${declaredType}'`,
              'error',
              stmt.sourceLocation,
            ));
          }
          env.define(stmt.name, declaredType);
        } else {
          env.declare(stmt.name, initType);
        }
        // Record affine alias: when the new local is affine-typed
        // and its initializer is itself an affine origin (param or
        // contract property), bind the local name to that origin so
        // a subsequent consume of either the local or the origin is
        // detected as a double-consume.
        // F-0129: also when the local is NOT affine-typed but its
        // initializer carries affine origins (an upcast to ByteString, a
        // ternary, an array literal), so the lineage survives the binding.
        const declType = stmt.type ? typeNodeToTType(stmt.type) : initType;
        let origins = this.affineOriginsOfExpr(stmt.init, env);
        if (origins.length === 0 && AFFINE_TYPES.has(declType)) {
          const origin = this.affineOriginOfExpr(stmt.init);
          if (origin) origins = [origin];
        }
        // A local with no origins shadows any alias of the same name for
        // the rest of its scope; the enclosing scope's alias comes back
        // when the scope ends (see withScopedAliases).
        if (origins.length > 0) {
          this.affineAliases.set(stmt.name, origins);
        } else {
          this.affineAliases.delete(stmt.name);
        }
        break;
      }

      case 'assignment': {
        this.refuseContinuationAmountWrite(stmt.target, stmt.sourceLocation);
        this.refuseBarePropertyWrite(stmt.target, env, stmt.sourceLocation);
        this.refuseNonLvalueWrite(stmt.target, stmt.sourceLocation);
        const targetType = this.inferExprType(stmt.target, env);
        const valueType = this.inferExprType(stmt.value, env);
        if (!isSubtype(valueType, targetType)) {
          this.errors.push(makeDiagnostic(
            `Type '${valueType}' is not assignable to type '${targetType}'`,
            'error',
            stmt.sourceLocation,
          ));
        }
        // `let p = []` has no element type until an array is assigned to it.
        if (stmt.target.kind === 'identifier' && targetType === '<unknown>[]'
            && valueType !== '<unknown>[]' && valueType.endsWith('[]')) {
          env.update(stmt.target.name, valueType);
        }
        break;
      }

      case 'if_statement': {
        const condType = this.inferExprType(stmt.condition, env);
        if (condType !== BOOLEAN) {
          this.errors.push(makeDiagnostic(
            `If condition must be boolean, got '${condType}'`,
            'error',
            stmt.sourceLocation,
          ));
        }
        // F-222: the arms are mutually exclusive, so each is checked against
        // the consumed set as it stood before the if; afterwards a value
        // consumed in either arm counts as consumed.
        const consumedBefore = new Set(this.consumedValues);
        env.pushScope();
        this.withScopedAliases(() => this.checkStatements(stmt.then, env, stmt.sourceLocation));
        env.popScope();
        const consumedAfterThen = this.consumedValues;
        this.consumedValues = consumedBefore;
        if (stmt.else) {
          env.pushScope();
          this.withScopedAliases(() => this.checkStatements(stmt.else!, env, stmt.sourceLocation));
          env.popScope();
        }
        for (const origin of consumedAfterThen) this.consumedValues.add(origin);
        break;
      }

      case 'for_statement': {
        const loopScope = env.depth;
        const repeats = loopMayRunTwice(stmt);
        env.pushScope();
        const aliasesBeforeLoop = new Map(this.affineAliases);
        // Check init
        this.checkStatement(stmt.init, env);
        // Check condition
        const condType = this.inferExprType(stmt.condition, env);
        if (condType !== BOOLEAN) {
          this.errors.push(makeDiagnostic(
            `For loop condition must be boolean, got '${condType}'`,
            'error',
            stmt.sourceLocation,
          ));
        }
        // R-065: the update clause used to be skipped entirely, so
        // `for (let i = 0n; i < 3n; undefinedFn())` compiled clean -- a hole in
        // the rule that only Rúnar builtins and contract methods are callable
        // (CLAUDE.md names `console.log` explicitly). `02-validate.ts`
        // separately restricts the clause to a unit-step advance; this is the
        // type-level half of the same guard.
        this.checkStatement(stmt.update, env);
        // Check body. F-110: the body runs once per iteration; see
        // `repeatingLoopScopes`.
        if (repeats) this.repeatingLoopScopes.push(loopScope);
        this.checkStatements(stmt.body, env, stmt.sourceLocation);
        if (repeats) this.repeatingLoopScopes.pop();
        this.affineAliases = aliasesBeforeLoop;
        env.popScope();
        break;
      }

      case 'expression_statement':
        this.inferExprType(stmt.expression, env);
        break;

      case 'return_statement':
        if (stmt.value) {
          const valueType = this.inferExprType(stmt.value, env);
          this.returnTypeSink?.push(valueType);
          this.currentReturnTypes.push(valueType);
          // D12 FE-F4: the declared return type is enforced, strictly — an
          // unresolved value is not assignable to anything here.
          const declared = this.currentMethod?.returnType;
          if (declared) {
            const declaredType = typeNodeToTType(declared);
            if (valueType === '<unknown>' || !isSubtype(valueType, declaredType)) {
              this.errors.push(makeDiagnostic(
                declaredReturnMismatchMessage(this.currentMethod!.name, valueType, declaredType),
                'error',
                stmt.sourceLocation,
              ));
            }
          }
        }
        break;
    }
  }

  /**
   * Infer the type of an expression. Returns the inferred type string.
   */
  inferExprType(expr: Expression, env: TypeEnv): TType {
    switch (expr.kind) {
      case 'bigint_literal':
        return BIGINT;

      case 'bool_literal':
        return BOOLEAN;

      case 'bytestring_literal':
        return BYTESTRING;

      case 'identifier': {
        if (expr.name === 'this') return '<this>';
        if (expr.name === 'super') return '<super>';
        if (expr.name === 'true' || expr.name === 'false') return BOOLEAN;
        // The blank identifier. `_ = x` is the Go / Rust / Zig discard idiom and
        // the Go DSL frontend emits it as an assignment TARGET, so it reaches the
        // identifier arm as a name to be typed. It is a discard, not a reference:
        // nothing is being looked up, so `undefined` is the wrong word for it.
        // Measured at the parent commit, go/rust/python/zig/ruby/java all compiled
        // `_ = doubled` to the same 7652957c009c77 while TS alone refused it with
        // "Undefined variable '_'" — invariant 1 (all seven parse all nine
        // surfaces) already broken for this shape. Listing it here rather than
        // letting the new fall-through reject it keeps the six tiers' bytes and
        // brings the seventh into line.
        if (expr.name === '_') return '<unknown>';

        const t = env.lookup(expr.name);
        if (t !== undefined) return t;

        // Check if it's a builtin function name (used as a reference)
        if (BUILTIN_FUNCTIONS.has(expr.name)) return '<builtin>';

        // Check if it's a contract property used as a bare identifier
        // (some frontends like Solidity and Java emit `pubKeyHash` instead of
        // `this.pubKeyHash`).
        //
        // This is deliberately checked BEFORE KNOWN_GLOBALS: a property named
        // `EC_P` / `EC_N` / `EC_G` / `SigHash` shadows the global, which is
        // what the other six tiers do and what lexical scoping implies. With
        // the two the other way round, a Java-surface contract declaring
        // `Bigint EC_G` and calling `ecMul(EC_G, k)` typed the bigint property
        // as the global `Point` and compiled a 424 KB EC scalar multiply over
        // a value that is not a point — while go, rust, python, zig, ruby and
        // java all rejected the same source with "argument 1 of ecMul():
        // expected 'Point', got 'bigint'".
        const propType = this.propTypes.get(expr.name);
        if (propType !== undefined) return propType;

        // Check if it's a known global constant
        const globalType = KNOWN_GLOBALS.get(expr.name);
        if (globalType !== undefined) return globalType;

        // Undeclared variable -- emit error
        this.errors.push(makeDiagnostic(
          `Undefined variable '${expr.name}'`,
          'error',
          expr.sourceLocation,
        ));
        return '<unknown>';
      }

      case 'property_access': {
        // this.x
        const propType = this.propTypes.get(expr.property);
        if (propType) return propType;

        this.errors.push(makeDiagnostic(
          `Property '${expr.property}' does not exist on the contract`,
          'error',
          expr.sourceLocation,
        ));
        return '<unknown>';
      }

      case 'member_expr': {
        const objType = this.inferExprType(expr.object, env);

        // this.method -> return function type
        if (objType === '<this>') {
          // Check if it's a property
          const propType = this.propTypes.get(expr.property);
          if (propType) return propType;

          // Check if it's a method
          if (this.methodSigs.has(expr.property)) return '<method>';

          // Special: getStateScript
          if (expr.property === 'getStateScript') return '<method>';

          this.errors.push(makeDiagnostic(
            `Property or method '${expr.property}' does not exist on the contract`,
            'error',
            expr.sourceLocation,
          ));
          return '<unknown>';
        }

        // R-143: every diagnostic in this branch passes a location. They are the
      // `ctx: runar.StatefulContext` calling convention — the shape the
      // `.runar.zig` surface uses — and all thirteen of them used to omit it,
      // while the sibling `this.<intrinsic>` branch a hundred lines below
      // passed it for the identical checks. Same mistake, reported as
      // `Counter.runar.ts:14:4: addOutput() expects …` on one surface and as a
      // bare sentence with no file, line or column on the other.
      if (isStatefulContextType(objType)) {
          if (expr.property === 'txPreimage') return 'SigHashPreimage';
          if (expr.property === 'getStateScript' || expr.property === 'addOutput' || expr.property === 'addRawOutput' || expr.property === 'addDataOutput') {
            return '<method>';
          }
        }

        // SigHash.ALL, SigHash.FORKID, etc.
        if (expr.object.kind === 'identifier' && expr.object.name === 'SigHash') {
          return BIGINT;
        }

        return '<unknown>';
      }

      case 'binary_expr':
        return this.checkBinaryExpr(expr, env);

      case 'unary_expr':
        return this.checkUnaryExpr(expr, env);

      case 'call_expr':
        return this.checkCallExpr(expr, env);

      case 'ternary_expr': {
        const condType = this.inferExprType(expr.condition, env);
        if (condType !== BOOLEAN) {
          this.errors.push(makeDiagnostic(
            `Ternary condition must be boolean, got '${condType}'`,
            'error',
            expr.sourceLocation,
          ));
        }
        const consequentType = this.inferExprType(expr.consequent, env);
        const alternateType = this.inferExprType(expr.alternate, env);

        if (consequentType !== alternateType) {
          // Allow subtypes
          if (isSubtype(alternateType, consequentType)) return consequentType;
          if (isSubtype(consequentType, alternateType)) return alternateType;

          this.errors.push(makeDiagnostic(
            `Ternary branches have incompatible types: '${consequentType}' and '${alternateType}'`,
            'error',
            expr.sourceLocation,
          ));
        }
        return consequentType;
      }

      case 'index_access': {
        const objType = this.inferExprType(expr.object, env);
        const indexType = this.inferExprType(expr.index, env);

        // `this[0]` split the empty `this` placeholder: the script could never
        // succeed.
        if (objType === '<this>') {
          this.errors.push(makeDiagnostic(
            "Cannot index a value of type '<this>'",
            'error',
            expr.sourceLocation ?? this.currentStmtLoc,
          ));
        }

        if (!isBigintFamily(indexType)) {
          this.errors.push(makeDiagnostic(
            `Array index must be bigint, got '${indexType}'`,
            'error',
            expr.sourceLocation,
          ));
        }

        // If the object type ends with '[]', return the element type
        if (objType.endsWith('[]')) {
          return objType.slice(0, -2);
        }

        return '<unknown>';
      }

      case 'increment_expr':
      case 'decrement_expr': {
        this.refuseContinuationAmountWrite(expr.operand, expr.sourceLocation);
        this.refuseBarePropertyWrite(expr.operand, env, expr.sourceLocation ?? this.currentStmtLoc);
        this.refuseNonLvalueWrite(expr.operand, expr.sourceLocation ?? this.currentStmtLoc);
        const operandType = this.inferExprType(expr.operand, env);
        if (!isBigintFamily(operandType)) {
          this.errors.push(makeDiagnostic(
            `${expr.kind === 'increment_expr' ? '++' : '--'} operator requires bigint, got '${operandType}'`,
            'error',
            expr.sourceLocation,
          ));
        }
        return BIGINT;
      }

      case 'array_literal': {
        if (expr.elements.length === 0) {
          return '<unknown>[]';
        }
        const elemType = this.inferExprType(expr.elements[0]!, env);
        for (let i = 1; i < expr.elements.length; i++) {
          const et = this.inferExprType(expr.elements[i]!, env);
          if (!isSubtype(et, elemType) && et !== '<unknown>') {
            this.errors.push(makeDiagnostic(
              `Array element type mismatch: expected '${elemType}', got '${et}'`,
              'error',
              expr.sourceLocation ?? this.currentStmtLoc,
            ));
          }
        }
        return `${elemType}[]`;
      }
    }
  }

  private checkBinaryExpr(
    expr: Extract<Expression, { kind: 'binary_expr' }>,
    env: TypeEnv,
  ): TType {
    const leftType = this.inferExprType(expr.left, env);
    const rightType = this.inferExprType(expr.right, env);

    // D12 FE-F1: the operators whose opcode depends on the operand family
    // record the family the TYPE CHECKER resolved; ANF lowering reads it and
    // nothing else. `+` and `& | ^` already refuse an operand that is neither
    // a byte string nor a number (below); equality accepted `<unknown>`, so it
    // is refused here rather than lowered as a guess.
    if (TYPED_BINARY_OPS.has(expr.op)) {
      const lf = operandFamily(leftType);
      const rf = operandFamily(rightType);
      if (lf !== null && lf === rf) {
        expr.operandType = lf;
      } else if ((lf === null || rf === null) && (expr.op === '===' || expr.op === '!==')) {
        this.errors.push(makeDiagnostic(
          unresolvedOperandTypesMessage(expr.op, leftType, rightType),
          'error',
          expr.sourceLocation ?? this.currentStmtLoc,
        ));
      }
    }

    // ByteString concatenation: ByteString + ByteString -> ByteString (via OP_CAT)
    if (expr.op === '+') {
      if (isByteFamily(leftType) && isByteFamily(rightType)) {
        return BYTESTRING;
      }
    }

    // Arithmetic operators: bigint x bigint -> bigint
    const arithmeticOps = new Set(['+', '-', '*', '/', '%']);
    if (arithmeticOps.has(expr.op)) {
      if (!isBigintFamily(leftType)) {
        this.errors.push(makeDiagnostic(
          `Left operand of '${expr.op}' must be bigint, got '${leftType}'`,
          'error',
          expr.left.sourceLocation,
        ));
      }
      if (!isBigintFamily(rightType)) {
        this.errors.push(makeDiagnostic(
          `Right operand of '${expr.op}' must be bigint, got '${rightType}'`,
          'error',
          expr.right.sourceLocation,
        ));
      }
      return BIGINT;
    }

    // Comparison operators: bigint x bigint -> boolean
    const comparisonOps = new Set(['<', '<=', '>', '>=']);
    if (comparisonOps.has(expr.op)) {
      if (!isBigintFamily(leftType)) {
        this.errors.push(makeDiagnostic(
          `Left operand of '${expr.op}' must be bigint, got '${leftType}'`,
          'error',
          expr.left.sourceLocation,
        ));
      }
      if (!isBigintFamily(rightType)) {
        this.errors.push(makeDiagnostic(
          `Right operand of '${expr.op}' must be bigint, got '${rightType}'`,
          'error',
          expr.right.sourceLocation,
        ));
      }
      return BOOLEAN;
    }

    // Equality operators: T x T -> boolean (any matching types)
    const equalityOps = new Set(['===', '!==']);
    if (equalityOps.has(expr.op)) {
      // Allow comparison between compatible types
      if (!isSubtype(leftType, rightType) && !isSubtype(rightType, leftType)) {
        if (leftType !== '<unknown>' && rightType !== '<unknown>') {
          this.errors.push(makeDiagnostic(
            `Cannot compare '${leftType}' and '${rightType}' with '${expr.op}'`,
            'error',
            expr.sourceLocation,
          ));
        }
      }
      return BOOLEAN;
    }

    // Logical operators: boolean x boolean -> boolean
    const logicalOps = new Set(['&&', '||']);
    if (logicalOps.has(expr.op)) {
      if (leftType !== BOOLEAN && leftType !== '<unknown>') {
        this.errors.push(makeDiagnostic(
          `Left operand of '${expr.op}' must be boolean, got '${leftType}'`,
          'error',
          expr.left.sourceLocation,
        ));
      }
      if (rightType !== BOOLEAN && rightType !== '<unknown>') {
        this.errors.push(makeDiagnostic(
          `Right operand of '${expr.op}' must be boolean, got '${rightType}'`,
          'error',
          expr.right.sourceLocation,
        ));
      }
      return BOOLEAN;
    }

    // Shift operators: bigint x bigint -> bigint
    const shiftOps = new Set(['<<', '>>']);
    if (shiftOps.has(expr.op)) {
      if (!isBigintFamily(leftType)) {
        this.errors.push(makeDiagnostic(
          `Left operand of '${expr.op}' must be bigint, got '${leftType}'`,
          'error',
          expr.left.sourceLocation,
        ));
      }
      if (!isBigintFamily(rightType)) {
        this.errors.push(makeDiagnostic(
          `Right operand of '${expr.op}' must be bigint, got '${rightType}'`,
          'error',
          expr.right.sourceLocation,
        ));
      }
      return BIGINT;
    }

    // Bitwise operators: bigint x bigint -> bigint, or ByteString x ByteString -> ByteString
    const bitwiseOps = new Set(['&', '|', '^']);
    if (bitwiseOps.has(expr.op)) {
      if (isByteFamily(leftType) && isByteFamily(rightType)) {
        return BYTESTRING;
      }
      if (!isBigintFamily(leftType)) {
        this.errors.push(makeDiagnostic(
          `Left operand of '${expr.op}' must be bigint or ByteString, got '${leftType}'`,
          'error',
          expr.left.sourceLocation,
        ));
      }
      if (!isBigintFamily(rightType)) {
        this.errors.push(makeDiagnostic(
          `Right operand of '${expr.op}' must be bigint or ByteString, got '${rightType}'`,
          'error',
          expr.right.sourceLocation,
        ));
      }
      return BIGINT;
    }

    return '<unknown>';
  }

  private checkUnaryExpr(
    expr: Extract<Expression, { kind: 'unary_expr' }>,
    env: TypeEnv,
  ): TType {
    const operandType = this.inferExprType(expr.operand, env);

    switch (expr.op) {
      case '!':
        if (operandType !== BOOLEAN && operandType !== '<unknown>') {
          this.errors.push(makeDiagnostic(
            `Operand of '!' must be boolean, got '${operandType}'`,
            'error',
            expr.sourceLocation,
          ));
        }
        return BOOLEAN;

      case '-':
        if (!isBigintFamily(operandType)) {
          this.errors.push(makeDiagnostic(
            `Operand of unary '-' must be bigint, got '${operandType}'`,
            'error',
            expr.sourceLocation,
          ));
        }
        return BIGINT;

      case '~':
        // D12 FE-F1: see checkBinaryExpr.
        if (isByteFamily(operandType)) {
          expr.operandType = 'bytes';
          return BYTESTRING;
        }
        if (isBigintFamily(operandType)) expr.operandType = 'numeric';
        if (!isBigintFamily(operandType)) {
          this.errors.push(makeDiagnostic(
            `Operand of '~' must be bigint or ByteString, got '${operandType}'`,
            'error',
            expr.sourceLocation,
          ));
        }
        return BIGINT;
    }
  }

  private checkCallExpr(
    expr: Extract<Expression, { kind: 'call_expr' }>,
    env: TypeEnv,
  ): TType {
    const callee = expr.callee;
    const args = expr.args;

    // super() call in constructor
    if (callee.kind === 'identifier' && callee.name === 'super') {
      if (this.currentMethod) {
        this.errors.push(makeDiagnostic(
          `super() is only valid in a constructor; method '${this.currentMethod.name}' calls it. In a method its arguments ` +
            'would be evaluated and dropped. Remove the call',
          'error',
          this.currentStmtLoc,
        ));
      }
      // super() calls don't need type checking of args vs a signature;
      // the validator checks that super() passes all properties.
      for (const arg of args) {
        this.inferExprType(arg, env);
      }
      return VOID;
    }

    // Direct builtin call: assert(...), checkSig(...), sha256(...), etc.
    if (callee.kind === 'identifier') {
      // `asm` is a compile-time intrinsic — the parser has already
      // rewritten the `{ body, in_arity?, out_arity? }` object-literal
      // argument into three positional args (body, in_arity, out_arity).
      // Statement form returns void. The expression form
      // `asm<T>({...})` carries the captured return type on
      // `expr.asmReturnType` and produces a value of that type.
      if (callee.name === 'asm') {
        for (const arg of args) {
          this.inferExprType(arg, env);
        }
        if (expr.asmReturnType) {
          return expr.asmReturnType;
        }
        return VOID;
      }

      // F-0029: a bare call that lowering would hand to a private method named
      // exactly like a built-in (same argument count, not an intrinsic
      // lowering takes first) would replace the built-in, so refuse it. A count
      // mismatch is refused below or by R-189 in lowering; `this.f(...)` names the
      // own method and stays legal.
      if (
        this.contract.methods.some(m => m.visibility === 'private' && m.name === callee.name && m.params.length === args.length) &&
        isBuiltinName(callee.name) && !lowersAsIntrinsic(callee.name, args)
      ) {
        this.errors.push(makeDiagnostic(
          `Private method '${callee.name}' is named like a built-in function, so the call to '${callee.name}' is ambiguous; rename the method.`,
          'error',
          expr.sourceLocation ?? this.currentStmtLoc,
        ));
      }

      const sig = BUILTIN_FUNCTIONS.get(callee.name);
      if (sig) {
        return this.checkCallArgs(callee.name, sig, args, env);
      }

      // Check if it's a known contract method (called without this.)
      const methodSig = this.methodSigs.get(callee.name);
      if (methodSig) {
        return this.checkCallArgs(callee.name, methodSig, args, env);
      }

      // Check if it's a local variable in the environment -- F-208: Rúnar
      // has no first-class functions, so a bound local can never be called.
      // This used to return '<unknown>' with NO diagnostic, silently
      // accepting `const f: bigint = a; const r = f(a, a, a);`.
      const localType = env.lookup(callee.name);
      if (localType) {
        this.errors.push(makeDiagnostic(
          `Local variable '${callee.name}' is not callable. Rúnar has no first-class functions; only built-in functions and contract methods can be called.`,
          'error',
          expr.sourceLocation,
        ));
        for (const arg of args) {
          this.inferExprType(arg, env);
        }
        return '<unknown>';
      }

      const goOnlyFamily = GO_ONLY_BUILTINS.get(callee.name);
      if (goOnlyFamily !== undefined) {
        // N-398: a real Rúnar builtin (runar-lang exports it, builtin-arity.ts
        // lists it) scoped to the Go tier by project policy. "Unknown function"
        // would send the author hunting for a typo. Same sentence as Python's
        // GO_ONLY_BUILTINS (R-258/R-259) and Rust's go_only_builtin_family (N-238).
        // F-0923: verifySP1FRI is refused by the Go compiler too (F-007), so
        // "compile this contract with the Go compiler" would send the author
        // to a compiler that refuses it.
        const whereTo = callee.name === 'verifySP1FRI'
          ? `It is refused in every tier in v1 (F-007): the SP1 FRI verifier is not implemented and the Go compiler refuses it too, so there is no tier to compile this contract with. See docs/sp1-fri-verifier.md section 8.0.`
          : `Compile this contract with the Go compiler, or opt the fixture out of the TypeScript tier via source.json's "compilers" allowlist.`;
        this.errors.push(makeDiagnostic(
          `builtin '${callee.name}' belongs to the ${goOnlyFamily} family, which is scoped to the Go tier by project policy -- see CLAUDE.md ("EVM/STARK proof-system primitives") and conformance/README.md ("Per-fixture compiler allowlist"). ${whereTo}`,
          'error',
          expr.sourceLocation,
        ));
      } else {
        this.errors.push(makeDiagnostic(
          `Unknown function '${callee.name}'. Only Rúnar built-in functions and contract methods are allowed.`,
          'error',
          expr.sourceLocation,
        ));
      }
      for (const arg of args) {
        this.inferExprType(arg, env);
      }
      return '<unknown>';
    }

    // this.method(...) or this.getStateScript()
    if (callee.kind === 'property_access') {
      const methodName = callee.property;

      if (methodName === 'getStateScript') {
        if (args.length !== 0) {
          this.errors.push(makeDiagnostic(
            `getStateScript() takes no arguments`,
            'error',
            expr.sourceLocation ?? this.currentStmtLoc,
          ));
        }
        return BYTESTRING;
      }

      if (methodName === 'addOutput') {
        const normalizedArgs = flattenAddOutputArgs(args);
        if (this.contract.parentClass !== 'StatefulSmartContract') {
          this.errors.push(makeDiagnostic(
            `addOutput() is only available in StatefulSmartContract`,
            'error',
            expr.sourceLocation ?? this.currentStmtLoc,
          ));
          return VOID;
        }
        const mutableProps = expandedStateSlots(this.contract.properties);
        const expectedArgCount = 1 + mutableProps.length;
        if (normalizedArgs.length !== expectedArgCount) {
          this.errors.push(makeDiagnostic(
            `addOutput() expects ${expectedArgCount} argument(s): satoshis + ${mutableProps.length} state value(s), got ${normalizedArgs.length}`,
            'error',
            expr.sourceLocation ?? this.currentStmtLoc,
          ));
        }
        // Type-check: first arg = bigint (satoshis)
        if (normalizedArgs.length >= 1) {
          const satoshisType = this.inferExprType(normalizedArgs[0]!, env);
          if (!isBigintFamily(satoshisType) && satoshisType !== '<unknown>') {
            this.errors.push(makeDiagnostic(
              `addOutput() first argument (satoshis) must be bigint, got '${satoshisType}'`,
              'error',
              args[0]!.sourceLocation ?? this.currentStmtLoc,
            ));
          }
        }
        // Type-check: remaining args match mutable property types
        for (let i = 0; i < mutableProps.length && i + 1 < normalizedArgs.length; i++) {
          const argType = this.inferExprType(normalizedArgs[i + 1]!, env);
          const propType = typeNodeToTType(mutableProps[i]!.type);
          if (!isSubtype(argType, propType) && argType !== '<unknown>') {
            this.errors.push(makeDiagnostic(
              `addOutput() argument ${i + 2} (${mutableProps[i]!.name}) must be '${propType}', got '${argType}'`,
              'error',
              // R-126: the NORMALIZED list, not the raw one. A tuple-form call —
              // `addOutput(sats, [a, b, c])` — arrives here with args.length === 2
              // while the loop runs over normalizedArgs, so args[i + 1] is
              // undefined for every i >= 1 and reading .sourceLocation off it
              // threw a TypeError out of the typechecker. Same expression the
              // StatefulContext copy already uses.
              normalizedArgs[i + 1]!.sourceLocation ?? this.currentStmtLoc,
            ));
          }
        }
        // Infer remaining args
        for (let i = expectedArgCount; i < normalizedArgs.length; i++) {
          this.inferExprType(normalizedArgs[i]!, env);
        }
        return VOID;
      }

      if (methodName === 'addRawOutput') {
        if (this.contract.parentClass !== 'StatefulSmartContract') {
          this.errors.push(makeDiagnostic(
            `addRawOutput() is only available in StatefulSmartContract`,
            'error',
            expr.sourceLocation ?? this.currentStmtLoc,
          ));
          return VOID;
        }
        if (args.length !== 2) {
          this.errors.push(makeDiagnostic(
            `addRawOutput() expects 2 arguments (satoshis, scriptBytes), got ${args.length}`,
            'error',
            expr.sourceLocation ?? this.currentStmtLoc,
          ));
        }
        if (args.length >= 1) {
          const satoshisType = this.inferExprType(args[0]!, env);
          if (!isBigintFamily(satoshisType) && satoshisType !== '<unknown>') {
            this.errors.push(makeDiagnostic(
              `addRawOutput() first argument (satoshis) must be bigint, got '${satoshisType}'`,
              'error',
              args[0]!.sourceLocation ?? this.currentStmtLoc,
            ));
          }
        }
        if (args.length >= 2) {
          const scriptType = this.inferExprType(args[1]!, env);
          if (!isSubtype(scriptType, BYTESTRING) && scriptType !== '<unknown>') {
            this.errors.push(makeDiagnostic(
              `addRawOutput() second argument (scriptBytes) must be ByteString, got '${scriptType}'`,
              'error',
              args[1]!.sourceLocation ?? this.currentStmtLoc,
            ));
          }
        }
        return VOID;
      }

      if (methodName === 'addDataOutput') {
        if (this.contract.parentClass !== 'StatefulSmartContract') {
          this.errors.push(makeDiagnostic(
            `addDataOutput() is only available in StatefulSmartContract`,
            'error',
            expr.sourceLocation ?? this.currentStmtLoc,
          ));
          return VOID;
        }
        if (args.length !== 2) {
          this.errors.push(makeDiagnostic(
            `addDataOutput() expects 2 arguments (satoshis, scriptBytes), got ${args.length}`,
            'error',
            expr.sourceLocation ?? this.currentStmtLoc,
          ));
        }
        if (args.length >= 1) {
          const satoshisType = this.inferExprType(args[0]!, env);
          if (!isBigintFamily(satoshisType) && satoshisType !== '<unknown>') {
            this.errors.push(makeDiagnostic(
              `addDataOutput() first argument (satoshis) must be bigint, got '${satoshisType}'`,
              'error',
              args[0]!.sourceLocation ?? this.currentStmtLoc,
            ));
          }
        }
        if (args.length >= 2) {
          const scriptType = this.inferExprType(args[1]!, env);
          if (!isSubtype(scriptType, BYTESTRING) && scriptType !== '<unknown>') {
            this.errors.push(makeDiagnostic(
              `addDataOutput() second argument (scriptBytes) must be ByteString, got '${scriptType}'`,
              'error',
              args[1]!.sourceLocation ?? this.currentStmtLoc,
            ));
          }
        }
        return VOID;
      }

      // Check contract method signatures
      const methodSig = this.methodSigs.get(methodName);
      if (methodSig) {
        return this.checkCallArgs(methodName, methodSig, args, env);
      }

      this.errors.push(makeDiagnostic(
        `Unknown method 'this.${methodName}'. Only Rúnar built-in methods (addOutput, addRawOutput, addDataOutput, getStateScript) and contract methods are allowed.`,
        'error',
        expr.sourceLocation,
      ));
      for (const arg of args) {
        this.inferExprType(arg, env);
      }
      return '<unknown>';
    }

    // member_expr call: obj.method(...)
    if (callee.kind === 'member_expr') {
      const objType = this.inferExprType(callee.object, env);

      if (isStatefulContextType(objType)) {
        const methodName = callee.property;

        if (methodName === 'getStateScript') {
          if (args.length !== 0) {
            this.errors.push(makeDiagnostic(
              `getStateScript() takes no arguments`,
              'error',
              expr.sourceLocation ?? this.currentStmtLoc,
            ));
          }
          return BYTESTRING;
        }

        if (methodName === 'addOutput') {
          const normalizedArgs = flattenAddOutputArgs(args);
          if (this.contract.parentClass !== 'StatefulSmartContract') {
            this.errors.push(makeDiagnostic(
              `addOutput() is only available in StatefulSmartContract`,
              'error',
              expr.sourceLocation ?? this.currentStmtLoc,
            ));
            return VOID;
          }
          const mutableProps = expandedStateSlots(this.contract.properties);
          const expectedArgCount = 1 + mutableProps.length;
          if (normalizedArgs.length !== expectedArgCount) {
            this.errors.push(makeDiagnostic(
              `addOutput() expects ${expectedArgCount} argument(s): satoshis + ${mutableProps.length} state value(s), got ${normalizedArgs.length}`,
              'error',
              expr.sourceLocation ?? this.currentStmtLoc,
            ));
          }
          if (normalizedArgs.length >= 1) {
            const satoshisType = this.inferExprType(normalizedArgs[0]!, env);
            if (!isBigintFamily(satoshisType) && satoshisType !== '<unknown>') {
              this.errors.push(makeDiagnostic(
                `addOutput() first argument (satoshis) must be bigint, got '${satoshisType}'`,
                'error',
                normalizedArgs[0]!.sourceLocation ?? expr.sourceLocation ?? this.currentStmtLoc,
              ));
            }
          }
          for (let i = 0; i < mutableProps.length && i + 1 < normalizedArgs.length; i++) {
            const argType = this.inferExprType(normalizedArgs[i + 1]!, env);
            const propType = typeNodeToTType(mutableProps[i]!.type);
            if (!isSubtype(argType, propType) && argType !== '<unknown>') {
              this.errors.push(makeDiagnostic(
                `addOutput() argument ${i + 2} (${mutableProps[i]!.name}) must be '${propType}', got '${argType}'`,
                'error',
                normalizedArgs[i + 1]!.sourceLocation ?? expr.sourceLocation ?? this.currentStmtLoc,
              ));
            }
          }
          for (let i = expectedArgCount; i < normalizedArgs.length; i++) {
            this.inferExprType(normalizedArgs[i]!, env);
          }
          return VOID;
        }

        if (methodName === 'addRawOutput') {
          if (this.contract.parentClass !== 'StatefulSmartContract') {
            this.errors.push(makeDiagnostic(
              `addRawOutput() is only available in StatefulSmartContract`,
              'error',
              expr.sourceLocation ?? this.currentStmtLoc,
            ));
            return VOID;
          }
          if (args.length !== 2) {
            this.errors.push(makeDiagnostic(
              `addRawOutput() expects 2 arguments (satoshis, scriptBytes), got ${args.length}`,
              'error',
              expr.sourceLocation ?? this.currentStmtLoc,
            ));
          }
          if (args.length >= 1) {
            const satoshisType = this.inferExprType(args[0]!, env);
            if (!isBigintFamily(satoshisType) && satoshisType !== '<unknown>') {
              this.errors.push(makeDiagnostic(
                `addRawOutput() first argument (satoshis) must be bigint, got '${satoshisType}'`,
                'error',
                args[0]!.sourceLocation ?? expr.sourceLocation ?? this.currentStmtLoc,
              ));
            }
          }
          if (args.length >= 2) {
            const scriptType = this.inferExprType(args[1]!, env);
            if (!isSubtype(scriptType, BYTESTRING) && scriptType !== '<unknown>') {
              this.errors.push(makeDiagnostic(
                `addRawOutput() second argument (scriptBytes) must be ByteString, got '${scriptType}'`,
                'error',
                args[1]!.sourceLocation ?? expr.sourceLocation ?? this.currentStmtLoc,
              ));
            }
          }
          return VOID;
        }

        if (methodName === 'addDataOutput') {
          if (this.contract.parentClass !== 'StatefulSmartContract') {
            this.errors.push(makeDiagnostic(
              `addDataOutput() is only available in StatefulSmartContract`,
              'error',
              expr.sourceLocation ?? this.currentStmtLoc,
            ));
            return VOID;
          }
          if (args.length !== 2) {
            this.errors.push(makeDiagnostic(
              `addDataOutput() expects 2 arguments (satoshis, scriptBytes), got ${args.length}`,
              'error',
              expr.sourceLocation ?? this.currentStmtLoc,
            ));
          }
          if (args.length >= 1) {
            const satoshisType = this.inferExprType(args[0]!, env);
            if (!isBigintFamily(satoshisType) && satoshisType !== '<unknown>') {
              this.errors.push(makeDiagnostic(
                `addDataOutput() first argument (satoshis) must be bigint, got '${satoshisType}'`,
                'error',
                args[0]!.sourceLocation ?? expr.sourceLocation ?? this.currentStmtLoc,
              ));
            }
          }
          if (args.length >= 2) {
            const scriptType = this.inferExprType(args[1]!, env);
            if (!isSubtype(scriptType, BYTESTRING) && scriptType !== '<unknown>') {
              this.errors.push(makeDiagnostic(
                `addDataOutput() second argument (scriptBytes) must be ByteString, got '${scriptType}'`,
                'error',
                args[1]!.sourceLocation ?? expr.sourceLocation ?? this.currentStmtLoc,
              ));
            }
          }
          return VOID;
        }
      }

      if (objType === '<this>' || (callee.object.kind === 'identifier' && callee.object.name === 'this')) {
        const methodName = callee.property;

        if (methodName === 'getStateScript') {
          // F-0532: the same rule as the property_access branch above, and the
          // arguments are inferred so an unknown function among them is
          // refused rather than silently dropped by ANF lowering.
          if (args.length !== 0) {
            this.errors.push(makeDiagnostic(
              `getStateScript() takes no arguments`,
              'error',
              expr.sourceLocation ?? this.currentStmtLoc,
            ));
            for (const arg of args) {
              this.inferExprType(arg, env);
            }
          }
          return BYTESTRING;
        }

        // addOutput / addRawOutput — delegate to the property_access handler
        // by treating this.addOutput(...) the same as this.addOutput(...) via property_access.
        // This handles formats (Python, Move, etc.) that produce member_expr instead of property_access.
        if (methodName === 'addOutput') {
          const normalizedArgs = flattenAddOutputArgs(args);
          if (this.contract.parentClass !== 'StatefulSmartContract') {
            this.errors.push(makeDiagnostic(
              `addOutput() is only available in StatefulSmartContract`,
              'error',
              expr.sourceLocation ?? this.currentStmtLoc,
            ));
            return VOID;
          }
          const mutableProps = expandedStateSlots(this.contract.properties);
          const expectedArgCount = 1 + mutableProps.length;
          if (normalizedArgs.length !== expectedArgCount) {
            this.errors.push(makeDiagnostic(
              `addOutput() expects ${expectedArgCount} argument(s): satoshis + ${mutableProps.length} state value(s), got ${normalizedArgs.length}`,
              'error',
              expr.sourceLocation ?? this.currentStmtLoc,
            ));
          }
          if (normalizedArgs.length >= 1) {
            const satoshisType = this.inferExprType(normalizedArgs[0]!, env);
            if (!isBigintFamily(satoshisType) && satoshisType !== '<unknown>') {
              this.errors.push(makeDiagnostic(
                `addOutput() first argument (satoshis) must be bigint, got '${satoshisType}'`,
                'error',
                args[0]!.sourceLocation ?? this.currentStmtLoc,
              ));
            }
          }
          for (let i = 0; i < mutableProps.length && i + 1 < normalizedArgs.length; i++) {
            const argType = this.inferExprType(normalizedArgs[i + 1]!, env);
            const propType = typeNodeToTType(mutableProps[i]!.type);
            if (!isSubtype(argType, propType) && argType !== '<unknown>') {
              this.errors.push(makeDiagnostic(
                `addOutput() argument ${i + 2} (${mutableProps[i]!.name}) must be '${propType}', got '${argType}'`,
                'error',
                // R-126: the NORMALIZED list, not the raw one. A tuple-form call —
                // `addOutput(sats, [a, b, c])` — arrives here with args.length === 2
                // while the loop runs over normalizedArgs, so args[i + 1] is
                // undefined for every i >= 1 and reading .sourceLocation off it
                // threw a TypeError out of the typechecker. Same expression the
                // StatefulContext copy already uses.
                normalizedArgs[i + 1]!.sourceLocation ?? this.currentStmtLoc,
              ));
            }
          }
          for (let i = expectedArgCount; i < normalizedArgs.length; i++) {
            this.inferExprType(normalizedArgs[i]!, env);
          }
          return VOID;
        }

        if (methodName === 'addRawOutput') {
          if (this.contract.parentClass !== 'StatefulSmartContract') {
            this.errors.push(makeDiagnostic(
              `addRawOutput() is only available in StatefulSmartContract`,
              'error',
              expr.sourceLocation ?? this.currentStmtLoc,
            ));
            return VOID;
          }
          if (args.length !== 2) {
            this.errors.push(makeDiagnostic(
              `addRawOutput() expects 2 arguments (satoshis, scriptBytes), got ${args.length}`,
              'error',
              expr.sourceLocation ?? this.currentStmtLoc,
            ));
          }
          if (args.length >= 1) {
            const satoshisType = this.inferExprType(args[0]!, env);
            if (!isBigintFamily(satoshisType) && satoshisType !== '<unknown>') {
              this.errors.push(makeDiagnostic(
                `addRawOutput() first argument (satoshis) must be bigint, got '${satoshisType}'`,
                'error',
                args[0]!.sourceLocation ?? this.currentStmtLoc,
              ));
            }
          }
          if (args.length >= 2) {
            const scriptType = this.inferExprType(args[1]!, env);
            if (!isSubtype(scriptType, BYTESTRING) && scriptType !== '<unknown>') {
              this.errors.push(makeDiagnostic(
                `addRawOutput() second argument (scriptBytes) must be ByteString, got '${scriptType}'`,
                'error',
                args[1]!.sourceLocation ?? this.currentStmtLoc,
              ));
            }
          }
          return VOID;
        }

        if (methodName === 'addDataOutput') {
          if (this.contract.parentClass !== 'StatefulSmartContract') {
            this.errors.push(makeDiagnostic(
              `addDataOutput() is only available in StatefulSmartContract`,
              'error',
              expr.sourceLocation ?? this.currentStmtLoc,
            ));
            return VOID;
          }
          if (args.length !== 2) {
            this.errors.push(makeDiagnostic(
              `addDataOutput() expects 2 arguments (satoshis, scriptBytes), got ${args.length}`,
              'error',
              expr.sourceLocation ?? this.currentStmtLoc,
            ));
          }
          if (args.length >= 1) {
            const satoshisType = this.inferExprType(args[0]!, env);
            if (!isBigintFamily(satoshisType) && satoshisType !== '<unknown>') {
              this.errors.push(makeDiagnostic(
                `addDataOutput() first argument (satoshis) must be bigint, got '${satoshisType}'`,
                'error',
                args[0]!.sourceLocation ?? this.currentStmtLoc,
              ));
            }
          }
          if (args.length >= 2) {
            const scriptType = this.inferExprType(args[1]!, env);
            if (!isSubtype(scriptType, BYTESTRING) && scriptType !== '<unknown>') {
              this.errors.push(makeDiagnostic(
                `addDataOutput() second argument (scriptBytes) must be ByteString, got '${scriptType}'`,
                'error',
                args[1]!.sourceLocation ?? this.currentStmtLoc,
              ));
            }
          }
          return VOID;
        }

        const methodSig = this.methodSigs.get(methodName);
        if (methodSig) {
          return this.checkCallArgs(methodName, methodSig, args, env);
        }
      }

      // Object is not this/self — reject (e.g., Math.floor, console.log)
      const objName = callee.object.kind === 'identifier' ? callee.object.name : '<expr>';
      this.errors.push(makeDiagnostic(
        `Unknown function '${objName}.${callee.property}'. Only Rúnar built-in functions and contract methods are allowed.`,
        'error',
        expr.sourceLocation,
      ));
      for (const arg of args) {
        this.inferExprType(arg, env);
      }
      return '<unknown>';
    }

    // Fallback
    this.inferExprType(callee, env);
    for (const arg of args) {
      this.inferExprType(arg, env);
    }
    return '<unknown>';
  }

  private checkCallArgs(
    funcName: string,
    sig: FuncSig,
    args: Expression[],
    env: TypeEnv,
  ): TType {
    // Special case: assert can take 1 or 2 args
    if (funcName === 'assert') {
      if (args.length < 1 || args.length > 2) {
        this.errors.push(makeDiagnostic(
          `assert() expects 1 or 2 arguments, got ${args.length}`,
          'error',
          args[0]?.sourceLocation,
        ));
      }
      if (args.length >= 1) {
        const condType = this.inferExprType(args[0]!, env);
        if (condType !== BOOLEAN && condType !== '<unknown>') {
          this.errors.push(makeDiagnostic(
            `assert() condition must be boolean, got '${condType}'`,
            'error',
            args[0]!.sourceLocation,
          ));
        }
      }
      if (args.length >= 2) {
        this.inferExprType(args[1]!, env);
      }
      return sig.returnType;
    }

    // Special case: checkMultiSig uses array params (`Sig[]`,
    // `PubKey[]`). Arity is checked here, then the standard subtype
    // loop below validates the array element types — without this
    // fall-through, `checkMultiSig([1n], [2n])` (bigint[] for both)
    // would compile cleanly. 2026-04-30 audit finding F5.
    if (funcName === 'checkMultiSig') {
      if (args.length !== 2) {
        this.errors.push(makeDiagnostic(
          `checkMultiSig() expects 2 arguments, got ${args.length}`,
          'error',
          args[0]?.sourceLocation,
        ));
        // Infer remaining args so subsequent expressions can use
        // them, then return — there is nothing meaningful to subtype
        // check against the expected `Sig[]` / `PubKey[]` signature.
        for (const arg of args) {
          this.inferExprType(arg, env);
        }
        this.checkAffineConsumption(funcName, args, env);
        return sig.returnType;
      }
      // Fall through to the standard subtype check below.
    }

    // extractPrevOutputScript / requireOutputP2PKH — the index arg MUST
    // be a compile-time integer literal so the ANF lowering can derive a
    // stable auto-injected witness-param name (extractPrevOutputScript) or
    // a constant byte offset (requireOutputP2PKH).
    if (funcName === 'extractPrevOutputScript' || funcName === 'requireOutputP2PKH') {
      if (args.length >= 1) {
        let litValue: bigint | null = null;
        if (args[0]!.kind === 'bigint_literal') {
          litValue = (args[0] as { value: bigint }).value;
        } else if (
          args[0]!.kind === 'unary_expr' &&
          (args[0] as { op: string }).op === '-' &&
          (args[0] as { operand: { kind: string } }).operand.kind === 'bigint_literal' &&
          // N-060: this arm exists ONLY to reach the "must be >= 0" message
          // below, so it must surrender anything that is not actually
          // negative. `-0n` negates to 0n and would sail past that bound
          // check, but ANF lowering matches on a bare bigint_literal: on a
          // unary_expr it falls through to `load_const ''` and the covenant
          // the intrinsic was supposed to install is silently absent. Let it
          // fall to the non-literal-index diagnostic instead.
          -(args[0] as { operand: { value: bigint } }).operand.value < 0n
        ) {
          // Accept `-N` (UnaryExpr "-" over BigIntLiteral) so the bounds
          // check below produces a clear "must be >= 0" rather than the
          // misleading "must be an integer literal" message.
          const inner = (args[0] as { operand: { value: bigint } }).operand;
          litValue = -inner.value;
        } else {
          this.errors.push(makeDiagnostic(
            `${funcName}() argument 1 (index) must be an integer literal`,
            'error',
            args[0]!.sourceLocation,
          ));
        }
        if (litValue !== null) {
          // R-2: bound the index literal. For requireOutputP2PKH, the
          // emitted Stack-IR computes byte-offset = idx * 34; require
          // 0 <= idx <= 1000 to keep the offset well under script-int
          // max and to reject obvious nonsense (e.g. negative or
          // astronomically large).
          const INT64_MAX = 9223372036854775807n;
          const INT64_MIN = -9223372036854775808n;
          if (litValue > INT64_MAX || litValue < INT64_MIN) {
            this.errors.push(makeDiagnostic(
              `${funcName}() argument 1 (index) must fit in int64; got ${litValue.toString()}`,
              'error',
              args[0]!.sourceLocation,
            ));
          } else {
            if (litValue < 0n) {
              this.errors.push(makeDiagnostic(
                `${funcName}() argument 1 (index) must be >= 0; got ${litValue.toString()}`,
                'error',
                args[0]!.sourceLocation,
              ));
            }
            if (funcName === 'requireOutputP2PKH' && litValue > 0n) {
              this.errors.push(makeDiagnostic(
                `requireOutputP2PKH() argument 1 (outputIndex) must be 0 in v1; got ${litValue.toString()}. The emitted Stack-IR reads output i at byte offset i*34, but Bitcoin outputs are variable length, so for i > 0 that offset is not an output boundary: an attacker sizes output 0 freely and places the expected 34 P2PKH bytes inside its OP_RETURN payload, leaving the transaction's real output i to pay whoever they like. Offset 0 IS a boundary, so index 0 is sound; other indexes need a CompactSize walk the v1 codegen does not emit`,
                'error',
                args[0]!.sourceLocation,
              ));
            }
          }
        }
      }
    }

    // extractPrevOutputScript variable-arity special case (2-arg full-hash
    // or 3-arg prefix-hash form, Crit-2 BSVM Phase 13). Validates types +
    // literal-only on the optional prefixLen, then returns the signature's
    // return type to bypass the standard arg-count check below (which would
    // otherwise reject the 3-arg form against the 2-arg sig table entry).
    if (funcName === 'extractPrevOutputScript') {
      if (args.length !== 2 && args.length !== 3) {
        this.errors.push(makeDiagnostic(
          `extractPrevOutputScript() expects 2 or 3 arguments, got ${args.length}`,
          'error',
          args[0]?.sourceLocation,
        ));
      }
      if (args.length >= 1) {
        this.inferExprType(args[0]!, env); // already validated as literal above
      }
      if (args.length >= 2) {
        const argType = this.inferExprType(args[1]!, env);
        if (!isSubtype(argType, 'ByteString') && argType !== '<unknown>') {
          this.errors.push(makeDiagnostic(
            `Argument 2 of extractPrevOutputScript(): expected 'ByteString', got '${argType}'`,
            'error',
            args[1]!.sourceLocation,
          ));
        }
      }
      if (args.length === 3) {
        if (args[2]!.kind !== 'bigint_literal') {
          this.errors.push(makeDiagnostic(
            `extractPrevOutputScript() argument 3 (prefixLen) must be an integer literal when supplied`,
            'error',
            args[2]!.sourceLocation,
          ));
        } else {
          // R-4: bound the prefixLen literal. The intrinsic hashes
          // substr(witness, 0, prefixLen) and compares against a
          // 32-byte SHA-256 hash. prefixLen < 32 is suspicious (the
          // prefix bytes don't even cover a hash-sized chunk).
          // prefixLen > 4 MiB exceeds MAX_SCRIPT_BYTES — wouldn't
          // fit in a legal Bitcoin Script anyway.
          const n = (args[2] as { value: bigint }).value;
          const INT64_MAX = 9223372036854775807n;
          const INT64_MIN = -9223372036854775808n;
          if (n > INT64_MAX || n < INT64_MIN) {
            this.errors.push(makeDiagnostic(
              `extractPrevOutputScript() argument 3 (prefixLen) must fit in int64; got ${n.toString()}`,
              'error',
              args[2]!.sourceLocation,
            ));
          } else {
            if (n < 32n) {
              this.errors.push(makeDiagnostic(
                `extractPrevOutputScript() argument 3 (prefixLen) must be >= 32 (the hash assertion compares a 32-byte SHA-256); got ${n.toString()}`,
                'error',
                args[2]!.sourceLocation,
              ));
            }
            if (n > 4n * 1024n * 1024n) {
              this.errors.push(makeDiagnostic(
                `extractPrevOutputScript() argument 3 (prefixLen) must be <= MAX_SCRIPT_BYTES (4 MiB); got ${n.toString()}`,
                'error',
                args[2]!.sourceLocation,
              ));
            }
          }
        }
        this.inferExprType(args[2]!, env);
      }
      // Infer trailing args for arity > 3 so subsequent expressions resolve.
      for (let i = 3; i < args.length; i++) {
        this.inferExprType(args[i]!, env);
      }
      return sig.returnType;
    }

    // requireOutputP2PKH, currentBlockHeight and continuationAmount need the
    // auto-injected txPreimage / _newAmount — only available in
    // StatefulSmartContract methods.
    if (funcName === 'requireOutputP2PKH' || funcName === 'currentBlockHeight' || funcName === 'continuationAmount') {
      if (this.contract.parentClass !== 'StatefulSmartContract') {
        this.errors.push(makeDiagnostic(
          `${funcName}() is only available in StatefulSmartContract methods`,
          'error',
          args[0]?.sourceLocation,
        ));
      }
    }

    // F-265: substr(witness, start, len) lowers to a raw OP_SPLIT argument.
    // A literal negative start used to type-check as plain 'bigint' (the
    // standard subtype loop below never inspects a literal's VALUE) and
    // compile to a script that aborts at runtime -- `-5n` minimal-encodes
    // to `<85>`, which OP_SPLIT rejects. Catch the literal case (bare or
    // unary-negated BigIntLiteral) at compile time, mirroring the
    // extractPrevOutputScript/requireOutputP2PKH "must be >= 0" pattern
    // above. A non-literal start (a variable or computed expression) has
    // no static value to check and is unaffected.
    if (funcName === 'substr' && args.length >= 2) {
      let litValue: bigint | null = null;
      if (args[1]!.kind === 'bigint_literal') {
        litValue = (args[1] as { value: bigint }).value;
      } else if (
        args[1]!.kind === 'unary_expr' &&
        (args[1] as { op: string }).op === '-' &&
        (args[1] as { operand: { kind: string } }).operand.kind === 'bigint_literal'
      ) {
        litValue = -(args[1] as { operand: { value: bigint } }).operand.value;
      }
      if (litValue !== null && litValue < 0n) {
        this.errors.push(makeDiagnostic(
          `substr() argument 2 (start) must be >= 0; got ${litValue.toString()}`,
          'error',
          args[1]!.sourceLocation,
        ));
      }
    }

    // Standard argument count check
    if (args.length !== sig.params.length) {
      this.errors.push(makeDiagnostic(
        `${funcName}() expects ${sig.params.length} argument(s), got ${args.length}`,
        'error',
        args[0]?.sourceLocation,
      ));
    }

    const count = Math.min(args.length, sig.params.length);
    for (let i = 0; i < count; i++) {
      const argType = this.inferExprType(args[i]!, env);
      const expectedType = sig.params[i]!;

      if (!isSubtype(argType, expectedType) && argType !== '<unknown>') {
        this.errors.push(makeDiagnostic(
          `Argument ${i + 1} of ${funcName}(): expected '${expectedType}', got '${argType}'`,
          'error',
          args[i]!.sourceLocation,
        ));
      }
    }

    // Infer remaining args even if count mismatches
    for (let i = count; i < args.length; i++) {
      this.inferExprType(args[i]!, env);
    }

    // Affine type enforcement: check consuming function arguments
    this.checkAffineConsumption(funcName, args, env);

    return sig.returnType;
  }

  /**
   * Check affine type constraints: Sig and SigHashPreimage values may only
   * be consumed once (passed to a consuming function like checkSig or
   * checkPreimage).
   *
   * Tracks consumption by *origin*, not variable name, so aliases
   * (`const again = sig`) and property accesses (`this.sig`) cannot
   * be used to launder a double-consumption past the affine check.
   * 2026-04-30 audit finding F6.
   */
  private checkAffineConsumption(
    funcName: string,
    args: Expression[],
    env: TypeEnv,
  ): void {
    // N-109: a call to a contract method consumes the arguments at the
    // parameter positions that method consumes.
    // F-0738: own entries only. A plain-object index also finds inherited
    // members, so a helper named `toString` read Object.prototype.toString
    // here and the compile died with "consumedIndices is not iterable".
    const builtinConsumption = Object.hasOwn(CONSUMING_FUNCTIONS, funcName) ? CONSUMING_FUNCTIONS[funcName] : undefined;
    const methodConsumption = builtinConsumption || BUILTIN_FUNCTIONS.has(funcName)
      ? undefined
      : this.methodConsumedParams(funcName);
    const consumedIndices = builtinConsumption ?? methodConsumption?.params;
    if (!consumedIndices) return;

    for (const paramIndex of consumedIndices) {
      if (paramIndex >= args.length) continue;

      const arg = args[paramIndex]!;
      // F-0129: every affine origin the argument carries is consumed --
      // each element of an array literal (`checkMultiSig([sig, sig], ..)`),
      // an upcast alias, `toByteString(sig)`, either arm of a ternary.
      for (const origin of this.affineOriginsOfExpr(arg, env)) {
        // Render a short label for the diagnostic — local name,
        // alias, or `this.<prop>` form. We print the source label
        // (not the canonical origin) so the error message points
        // back at the call-site expression.
        const label = arg.kind === 'identifier' ? arg.name
          : arg.kind === 'property_access' ? `this.${arg.property}`
          : origin.startsWith('prop:') ? `this.${origin.slice('prop:'.length)}`
          : origin;

        if (this.consumedValues.has(origin) || this.consumedPerLoopIteration(origin, env)) {
          this.errors.push(makeDiagnostic(
            `affine value '${label}' has already been consumed`,
            'error',
            arg.sourceLocation,
          ));
        } else {
          this.consumedValues.add(origin);
        }
      }
    }

    // N-288: the call also consumes every property the method consumes.
    for (const origin of methodConsumption?.props ?? []) {
      const label = `this.${origin.slice('prop:'.length)}`;
      if (this.consumedValues.has(origin) || this.consumedPerLoopIteration(origin, env)) {
        this.errors.push(makeDiagnostic(
          `affine value '${label}' has already been consumed`,
          'error',
          args[0]?.sourceLocation ?? this.currentStmtLoc,
        ));
      } else {
        this.consumedValues.add(origin);
      }
    }
  }

  /**
   * N-109: the parameter indices (and, N-288, the property origin keys)
   * contract method `name` consumes, or undefined when `name` is not a
   * contract method.
   */
  private methodConsumedParams(name: string): MethodConsumption | undefined {
    if (!this.methodSigs.has(name)) return undefined;
    if (this.consumedParams === null) this.consumedParams = this.consumedParamSummary();
    return this.consumedParams.get(name);
  }

  /**
   * N-109: run the affine checker over each method body with a throwaway
   * diagnostics list and record which parameters end up consumed. Reusing the
   * checker (rather than a second walker) inherits alias, if-arm and loop
   * handling. Consumption only grows as summaries grow, so iterating until no
   * entry changes terminates, also for the recursive call graphs 02-validate
   * refuses separately.
   */
  private consumedParamSummary(): Map<string, MethodConsumption> {
    const summary = new Map<string, MethodConsumption>();
    for (const method of this.contract.methods) summary.set(method.name, { params: [], props: [] });
    let changed = true;
    while (changed) {
      changed = false;
      for (const method of this.contract.methods) {
        const scratch = new TypeChecker(this.contract, [], summary);
        const consumed = scratch.consumedParamIndices(method);
        const prev = summary.get(method.name)!;
        if (consumed.params.length !== prev.params.length || consumed.props.length !== prev.props.length) {
          summary.set(method.name, consumed);
          changed = true;
        }
      }
    }
    return summary;
  }

  /**
   * N-109: the indices of `method`'s parameters its body consumes, and
   * (N-288) the property origin keys it consumes.
   */
  private consumedParamIndices(method: MethodNode): MethodConsumption {
    const env = new TypeEnv();
    this.consumedValues = new Set();
    this.affineAliases = new Map();
    for (const param of method.params) {
      env.define(param.name, typeNodeToTType(param.type));
    }
    this.checkStatements(method.body, env, method.sourceLocation);
    const indices: number[] = [];
    method.params.forEach((param, i) => {
      if (this.consumedValues.has(param.name)) indices.push(i);
    });
    const props = [...this.consumedValues].filter(origin => origin.startsWith('prop:')).sort();
    return { params: indices, props };
  }

  /**
   * F-110: true when `origin` is bound outside the innermost enclosing loop
   * that may run two or more times, so this one syntactic consumption is
   * executed once per iteration — a double use. A property, or a name the env
   * does not bind (a bare-identifier property), is always outside.
   */
  private consumedPerLoopIteration(origin: string, env: TypeEnv): boolean {
    const innermost = this.repeatingLoopScopes[this.repeatingLoopScopes.length - 1];
    if (innermost === undefined) return false;
    if (origin.startsWith('prop:')) return true;
    return env.scopeIndexOf(origin) < innermost;
  }

  /**
   * Resolve the canonical *origin key* of an expression for affine
   * tracking. Identifiers resolve through the alias map; property
   * accesses use a `prop:<name>` namespace; everything else returns
   * undefined (meaning "no traceable affine origin").
   */
  private affineOriginOfExpr(expr: Expression): string | undefined {
    const bare = bareThisProperty(expr);
    if (bare !== undefined) return `prop:${bare}`;
    if (expr.kind === 'identifier') {
      // Reached only for an identifier with no recorded alias (F-0129:
      // aliased identifiers resolve through affineOriginsOfExpr first).
      return this.affineAliases.has(expr.name) ? undefined : expr.name;
    }
    if (expr.kind === 'property_access') {
      return `prop:${expr.property}`;
    }
    return undefined;
  }

  /**
   * F-0129: aliases follow lexical scope. Aliases recorded (or shadowed) by
   * declarations inside a block are dropped when the block ends, so a
   * same-named local in a sibling arm, or after the block, does not inherit
   * them, and an enclosing alias is honoured again after an inner shadow.
   */
  private withScopedAliases(body: () => void): void {
    const saved = new Map(this.affineAliases);
    body();
    this.affineAliases = saved;
  }

  /**
   * F-0129: the affine origin keys an expression carries, one entry per
   * affine value it can evaluate to (so a key may repeat):
   *   - an aliased local: its recorded origins;
   *   - an affine-typed identifier or property: its own origin;
   *   - an array literal: its elements' origins, concatenated;
   *   - a ternary: each origin at the larger of its counts in the two arms
   *     (one arm runs, so `c ? sig : sig` carries `sig` once);
   *   - `toByteString(x)`, an identity cast: x's origins.
   * Anything else carries none.
   */
  private affineOriginsOfExpr(expr: Expression, env: TypeEnv): string[] {
    const bare = bareThisProperty(expr);
    if (bare !== undefined) {
      const t = this.propTypes.get(bare);
      return t && AFFINE_TYPES.has(t) ? [`prop:${bare}`] : [];
    }
    switch (expr.kind) {
      case 'identifier': {
        // A copy: callers (the ternary case) append to the result.
        const aliased = this.affineAliases.get(expr.name);
        if (aliased) return [...aliased];
        const t = env.lookup(expr.name);
        return t && AFFINE_TYPES.has(t) ? [expr.name] : [];
      }
      case 'property_access': {
        const t = this.propTypes.get(expr.property);
        return t && AFFINE_TYPES.has(t) ? [`prop:${expr.property}`] : [];
      }
      case 'array_literal':
        return expr.elements.flatMap(e => this.affineOriginsOfExpr(e, env));
      case 'ternary_expr': {
        const result = this.affineOriginsOfExpr(expr.consequent, env);
        const alternate = this.affineOriginsOfExpr(expr.alternate, env);
        for (const origin of new Set(alternate)) {
          const extra = alternate.filter(o => o === origin).length
            - result.filter(o => o === origin).length;
          for (let i = 0; i < extra; i++) result.push(origin);
        }
        return result;
      }
      case 'call_expr':
        if (expr.callee.kind === 'identifier' && expr.callee.name === 'toByteString' && expr.args.length === 1) {
          return this.affineOriginsOfExpr(expr.args[0]!, env);
        }
        return [];
      default:
        return [];
    }
  }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * F-0254: the property a member read of the name `this` denotes. On surfaces
 * whose receiver is spelled differently, a scalar `this.x` is a `member_expr`,
 * not a `property_access`, yet lowering reads the same property, so the affine
 * rule must see one origin for both spellings.
 */
function bareThisProperty(expr: Expression): string | undefined {
  return expr.kind === 'member_expr' && expr.object.kind === 'identifier' && expr.object.name === 'this'
    ? expr.property
    : undefined;
}

/**
 * F-110: whether a for-statement may execute its body two or more times.
 * Mirrors the trip count `extractLoopShape` (04-anf-lower) unrolls; a shape it
 * cannot resolve is refused elsewhere and is treated as repeating here.
 */
function loopMayRunTwice(stmt: Extract<Statement, { kind: 'for_statement' }>): boolean {
  const literal = (e: Expression): bigint | null => {
    if (e.kind === 'bigint_literal') return e.value;
    if (e.kind === 'unary_expr' && e.op === '-') {
      const inner = literal(e.operand);
      return inner === null ? null : -inner;
    }
    return null;
  };
  const start = literal(stmt.init.init);
  const cond = stmt.condition;
  if (start === null || cond.kind !== 'binary_expr') return true;
  const bound = literal(cond.right);
  if (bound === null) return true;
  let count: bigint;
  switch (cond.op) {
    case '<': count = bound - start; break;
    case '<=': count = bound - start + 1n; break;
    case '>': count = start - bound; break;
    case '>=': count = start - bound + 1n; break;
    default: return true;
  }
  return count >= 2n;
}

function typeNodeToTType(node: TypeNode): TType {
  switch (node.kind) {
    case 'primitive_type':
      return node.name;
    case 'fixed_array_type': {
      const elemType = typeNodeToTType(node.element);
      return `${elemType}[]`;
    }
    case 'custom_type':
      return node.name;
  }
}

/**
 * D12 FE-F4: unify the types of a private method's `return` values (inferred
 * with the full environment). No value-returning `return` = void; values in
 * one family unify to that family; anything else is `<unknown>` — never a
 * best-effort pick, because every typed operator refuses `<unknown>`.
 */
function unifyReturnTypes(returnTypes: TType[]): TType {
  if (returnTypes.length === 0) return VOID;
  const first = returnTypes[0]!;
  if (returnTypes.every(t => t === first)) return first;
  if (returnTypes.every(t => BIGINT_SUBTYPES.has(t))) return BIGINT;
  if (returnTypes.every(t => BYTESTRING_SUBTYPES.has(t))) return BYTESTRING;
  return '<unknown>';
}

/** Inferred return types of undeclared private methods, per contract (FE-F4). */
const INFERRED_RETURN_TYPES = new WeakMap<ContractNode, Map<MethodNode, TType>>();

/** Binary operators whose lowering depends on the operand family (FE-F1). */
const TYPED_BINARY_OPS = new Set<string>(['+', '===', '!==', '&', '|', '^']);

/** The lowering family of a resolved type: bytes, a script number, or none. */
function operandFamily(t: TType): OperandType | null {
  if (BYTESTRING_SUBTYPES.has(t)) return 'bytes';
  if (BIGINT_SUBTYPES.has(t) || t === BOOLEAN) return 'numeric';
  return null;
}

/** D12 FE-F1: the one wording every tier emits. */
export function unresolvedOperandTypesMessage(op: string, left: string, right: string): string {
  return `Cannot resolve the operand types of '${op}' (got '${left}' and '${right}'): ` +
    'it must be known whether the operands are byte strings or numbers';
}

/** D12 FE-F4: the one wording every tier emits (types in first-seen order). */
export function incompatibleReturnTypesMessage(method: string, types: string[]): string {
  return `Method '${method}' returns values of incompatible types (${types.map((t) => `'${t}'`).join(', ')}); declare its return type`;
}

/** N-511: the one wording every tier emits. */
export function missingReturnMessage(method: string, declared: string): string {
  return `Method '${method}' declares return type '${declared}' but does not return a value on every path`;
}

/** N-511: the one wording every tier emits for a helper with no declared type. */
export function undeclaredMissingReturnMessage(method: string): string {
  return `Method '${method}' returns a value on some paths but not on every path`;
}

/** F-0040: the one wording every tier emits. */
export function nonTailReturnMessage(method: string): string {
  return `Method '${method}': this \`return\` is not the last statement executed on its path. ` +
    'Rúnar has no early exit, so the statements after it would still run and a later ' +
    '`return` would replace its value. A `return` may only end the method, end an arm ' +
    'of a trailing if/else, or end the then-arm of a guard `if (c) { ... return x; }` ' +
    'with no else that is itself in such a position. It may not appear in a loop body. ' +
    'Restructure the helper as an if/else.';
}

type ReturnStatementNode = Extract<Statement, { kind: 'return_statement' }>;

/**
 * F-0040: every `return` in `stmts` that is not the last statement executed on
 * its path.
 *
 * The ANF lowerer gives a helper the value of its LAST lowered binding. It
 * rewrites exactly one early-exit shape: an `if` with no else whose then-arm
 * ends in a `return`, followed by more statements (the rest becomes the
 * else-arm; see `lowerStatements` in 04-anf-lower.ts). Any other `return` that
 * is not last on its path is not an exit: the statements after it still run
 * and a later `return` replaces its value. So
 *
 *   private ok(a: bigint, b: bigint): boolean {
 *     if (a > 0n) { if (b !== this.secret) { return false; } }
 *     return true;
 *   }
 *
 * compiled to a helper that is always true, and the public method asserting
 * it was spendable by anyone, while TestContract (which exits at the first
 * `return`) rejected the same input.
 *
 * This walk mirrors `lowerStatements` and reports every `return` the rewrite
 * does not cover. No early exit is implemented; the author has to restructure.
 * It lives beside N-511 (not in the validator) so that it is reported together
 * with the other per-method type errors.
 */
function nonTailReturns(stmts: Statement[]): ReturnStatementNode[] {
  const found: ReturnStatementNode[] = [];
  for (let i = 0; i < stmts.length; i++) {
    const stmt = stmts[i]!;
    const last = i === stmts.length - 1;
    // The one early-exit shape the lowerer rewrites: the rest of the list
    // becomes the else-arm, so both are in tail position. `!stmt.else` is the
    // lowerer's own test: an explicit empty `else {}` is NOT rewritten by this
    // tier, so a return before it is not in tail position here.
    if (stmt.kind === 'if_statement' && !stmt.else && !last && endsWithReturn(stmt.then)) {
      found.push(...nonTailReturns(stmt.then), ...nonTailReturns(stmts.slice(i + 1)));
      return found;
    }
    if (!last) {
      found.push(...allReturns([stmt]));
    } else if (stmt.kind === 'if_statement') {
      found.push(...nonTailReturns(stmt.then), ...nonTailReturns(stmt.else ?? []));
    } else if (stmt.kind === 'for_statement') {
      found.push(...allReturns(stmt.body));
    }
  }
  return found;
}

/** F-0040: every `return` in `stmts`, at any nesting depth. */
function allReturns(stmts: Statement[]): ReturnStatementNode[] {
  return stmts.flatMap((s): ReturnStatementNode[] => {
    if (s.kind === 'return_statement') return [s];
    if (s.kind === 'if_statement') return [...allReturns(s.then), ...allReturns(s.else ?? [])];
    if (s.kind === 'for_statement') return allReturns(s.body);
    return [];
  });
}

/** F-0040: the lowerer's `branchEndsWithReturn`: ends in a `return`, or in an if/else whose arms both do. */
function endsWithReturn(stmts: Statement[]): boolean {
  const last = stmts[stmts.length - 1];
  if (!last) return false;
  if (last.kind === 'return_statement') return true;
  if (last.kind === 'if_statement' && last.else) return endsWithReturn(last.then) && endsWithReturn(last.else);
  return false;
}

/**
 * N-511: whether a statement list returns a value on every path. A list
 * returns when one of its statements does; `return <value>` returns; an `if`
 * returns only when it has an else and both arms return; a loop or an
 * expression statement never counts. (Surfaces whose trailing expression is
 * the value, .runar.rs / .runar.move / .runar.rb, turn it into a return in
 * the parser.)
 */
function returnsOnEveryPath(stmts: Statement[]): boolean {
  return stmts.some((s) => {
    if (s.kind === 'return_statement') return s.value !== undefined && s.value !== null;
    if (s.kind === 'if_statement') {
      return s.else !== undefined && returnsOnEveryPath(s.then) && returnsOnEveryPath(s.else);
    }
    return false;
  });
}

/** N-511: whether a value-less `return` appears anywhere in the list. */
function hasBareReturn(stmts: Statement[]): boolean {
  return stmts.some((s) => {
    if (s.kind === 'return_statement') return s.value === undefined || s.value === null;
    if (s.kind === 'if_statement') return hasBareReturn(s.then) || (s.else !== undefined && hasBareReturn(s.else));
    if (s.kind === 'for_statement') return hasBareReturn(s.body);
    return false;
  });
}

/** D12 FE-F4: the one wording every tier emits. */
export function declaredReturnMismatchMessage(method: string, actual: string, declared: string): string {
  return `Method '${method}' returns '${actual}', which is not assignable to its declared return type '${declared}'`;
}

/**
 * Lightweight static expression type inference that does not require
 * a type environment. Used for inferring return types of private methods
 * before the full type-check pass runs.
 */
function inferExprTypeStatic(expr: Expression): TType {
  switch (expr.kind) {
    case 'bigint_literal':
      return BIGINT;
    case 'bool_literal':
      return BOOLEAN;
    case 'bytestring_literal':
      return BYTESTRING;
    case 'identifier':
      if (expr.name === 'true' || expr.name === 'false') return BOOLEAN;
      return '<unknown>';
    case 'binary_expr': {
      const arithmeticOps = new Set(['+', '-', '*', '/', '%']);
      if (arithmeticOps.has(expr.op)) return BIGINT;
      const bitwiseOps = new Set(['&', '|', '^', '<<', '>>']);
      if (bitwiseOps.has(expr.op)) return BIGINT;
      // Comparison and equality operators, logical operators
      return BOOLEAN;
    }
    case 'unary_expr':
      if (expr.op === '!') return BOOLEAN;
      return BIGINT; // '-' and '~'
    case 'call_expr': {
      // Check if callee is a known builtin
      if (expr.callee.kind === 'identifier') {
        const sig = BUILTIN_FUNCTIONS.get(expr.callee.name);
        if (sig) return sig.returnType;
      }
      // this.method() via property_access
      if (expr.callee.kind === 'property_access') {
        const builtin = BUILTIN_FUNCTIONS.get(expr.callee.property);
        if (builtin) return builtin.returnType;
      }
      return '<unknown>';
    }
    case 'ternary_expr': {
      const consType = inferExprTypeStatic(expr.consequent);
      if (consType !== '<unknown>') return consType;
      return inferExprTypeStatic(expr.alternate);
    }
    case 'property_access':
    case 'member_expr':
    case 'index_access':
      return '<unknown>';
    case 'increment_expr':
    case 'decrement_expr':
      return BIGINT;
    case 'array_literal':
      return '<unknown>[]';
  }
}
