/**
 * Pass 4: ANF Lower
 *
 * Lowers the Rúnar AST to A-Normal Form (ANF) IR. This is the critical
 * transformation pass -- it flattens all nested expressions into a
 * sequence of let-bindings where every right-hand side is a simple value.
 *
 * Example:
 *   assert(checkSig(sig, this.pk))
 * becomes:
 *   let t0 = load_param("sig")
 *   let t1 = load_prop("pk")
 *   let t2 = call("checkSig", [t0, t1])
 *   let t3 = assert(t2)
 */

import type {
  ContractNode,
  ParamNode,
  Statement,
  Expression,
  TypeNode,
  OperandType,
} from '../ir/index.js';
import type {
  ANFProgram,
  ANFMethod,
  ANFParam,
  ANFBinding,
  ANFValue,
  ANFProperty,
  BinOp,
  ANFUnaryOp,
} from '../ir/index.js';
import { typecheck } from './03-typecheck.js';
import { MERGED_LOCAL_TEMP_PREFIX, MAX_LOOP_COUNT, PRESERVE } from '../ir/index.js';
import { computeSideEffectSummary, continuationShape } from './side-effect-summary.js';
import type { SideEffectSummary } from './side-effect-summary.js';
import { SIGHASH_DEFAULT } from './sighash-directive.js';
import { emitOutpointBinding, emitStatefulContinuation, emitStatefulPrologue } from './stateful-scaffold.js';
import { injectContinuationBinding, TWIN_BINDING_FIELD } from './continuation-binding.js';
import {
  loopOutputIntrinsicMessage,
  loopVariableReadOnlyMessage,
  ternaryOutputIntrinsicMessage,
} from './02-validate.js';
import { findLoopVariableWrites } from './loop-var-write.js';
import { planArrayLocals, type ArrayLocalPlan } from './array-locals.js';
import type { MethodNode, PropertyNode } from '../ir/runar-ast.js';
import type { BindingVariant } from '../ir/anf-ir.js';
import { UnknownANFKindError } from 'runar-ir-schema';

/** N-016: suffix of the binding name of a local that shadows a property. */
const SHADOW_LOCAL_SUFFIX = '@local';

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Lower a validated Rúnar AST to ANF IR.
 */
export function lowerToANF(contract: ContractNode): ANFProgram {
  // D12 FE-F1: operator lowering reads the operand family 03-typecheck records
  // on the AST. `compile()` always type-checks first; a caller handing this
  // public entry point a contract that never went through the type checker
  // gets it run here (its diagnostics are the caller's business), so the
  // types still come from the checker and never from a guess. A node the
  // checker could not type keeps no annotation and is refused below.
  if (hasUntypedOperator(contract)) typecheck(contract);
  // D25: the same for the twin-input binding. A caller that assembles its
  // own pipeline and skips injectContinuationBinding would otherwise lower a
  // mixed contract with no _spentOutpointHash, leaving its continuations
  // unbound. Idempotent: a contract that already carries the field is
  // returned unchanged, so the compiler's own path is unaffected.
  contract = injectContinuationBinding(contract);
  const properties = lowerProperties(contract);
  const methods = lowerMethods(contract);

  // Post-pass: lift update_prop from if-else branches into flat conditionals.
  // This prevents phantom stack entries in stack lowering for patterns like
  // position dispatch (different properties updated in different branches).
  for (const method of methods) {
    method.body = liftBranchUpdateProps(method.body, liftMutableProps(contract), !method.isPublic);
    if (method.isPublic) dropTerminalIfResults(method.body);
  }

  return {
    contractName: contract.name,
    properties,
    methods,
    // F-038: wire data, so `--emit-ir` -> `--ir` keeps the artifact's parentClass.
    parentClass: contract.parentClass,
  };
}

// ---------------------------------------------------------------------------
// Properties
// ---------------------------------------------------------------------------

function lowerProperties(contract: ContractNode): ANFProperty[] {
  const ctorAssigned = constructorAssignedProperties(contract);

  return contract.properties.map(prop => {
    const anfProp: ANFProperty = {
      name: prop.name,
      type: typeNodeToString(prop.type),
      readonly: prop.readonly,
    };

    // N-103: carry the expand-fixed-arrays marker into the ANF. The assembler
    // regroups the synthetic leaves back into one FixedArray state/ABI entry
    // from this chain, and the other six tiers all write it (N-095), so an ANF
    // without it is both a 1-vs-6 divergence against `expected-ir.json` and an
    // artifact whose `state.grid` accessor degrades into N raw scalars. Omitted
    // — not emitted empty — on ordinary properties, which is what keeps every
    // non-FixedArray contract's ANF bytes unchanged.
    if (prop.__syntheticArrayChain && prop.__syntheticArrayChain.length > 0) {
      anfProp.syntheticArrayChain = prop.__syntheticArrayChain.map(level => ({
        base: level.base,
        index: level.index,
        length: level.length,
      }));
    }

    // Extract literal value from property initializer. A property the
    // constructor assigns a PARAMETER to carries no compile-time value: the
    // constructor argument wins and the initializer degrades to a default.
    if (prop.initializer && !ctorAssigned.has(prop.name)) {
      anfProp.initialValue = extractLiteralValue(prop.initializer);
      checkStateBigintMagnitude(anfProp);
    }

    return anfProp;
  });
}

/**
 * Properties the constructor assigns a constructor PARAMETER to.
 *
 * These get their value from the deploy-time argument, so any initializer on
 * them is a default that the argument overrides — carrying it into
 * `initialValue` would bake the default into the artifact and silently discard
 * the argument (NEW-001). The property must instead stay in the constructor
 * slot list (`initialValue === undefined`) so the SDK writes the argument.
 *
 * This is the shared form of a rule the Zig surface has always applied in its
 * own parser, where `count: i64 = 0` beside `init(count: i64)` is the idiomatic
 * struct declaration and five conformance fixtures depend on the strip. Keying
 * on the ASSIGNMENT rather than on a name match generalises it to the shape
 * that actually occurs in-repo, `constructor(seed) { this.p = seed; }`.
 *
 * Deliberately narrow in three ways.
 *
 * 1. Only a BARE parameter reference counts. `this.a = 5n` assigns a literal,
 *    not an argument, and keeps its initializer; a computed form like
 *    `this.p = seed + 1n` is left alone because the constructor body is never
 *    lowered to script, so no tier could honour the arithmetic anyway.
 *
 * 2. The property↔parameter mapping must be ONE-TO-ONE. The artifact model is
 *    positional — the properties with no `initialValue` correspond in order to
 *    `abi.constructor.params` — so a parameter feeding two properties
 *    (`constructor(seed) { this.a = seed; this.b = seed; }`) has no
 *    representation: two state fields would face one argument and the SDK
 *    would leave the second undefined. That shape is ALREADY undeployable
 *    today when written without initializers (`deploy()` throws "Cannot
 *    convert undefined to a BigInt"), so stripping there would convert a
 *    wrong-state bug into a crash rather than fixing anything. It is left at
 *    today's behaviour and belongs to NEW-002, which is about making that
 *    correspondence explicit instead of positional.
 *
 * 3. A property assigned more than once in the constructor is skipped for the
 *    same reason — there is no single argument it corresponds to.
 */
function constructorAssignedProperties(contract: ContractNode): Set<string> {
  const out = new Set<string>();
  const ctor = contract.constructor;
  if (!ctor) return out;

  const params = new Set(ctor.params.map(p => p.name));
  // property -> the parameters assigned to it; parameter -> properties it feeds
  const propToParams = new Map<string, Set<string>>();
  const paramToProps = new Map<string, Set<string>>();

  for (const stmt of ctor.body) {
    if (stmt.kind !== 'assignment') continue;
    if (stmt.target.kind !== 'property_access') continue;
    const prop = stmt.target.property;
    if (stmt.value.kind !== 'identifier' || !params.has(stmt.value.name)) {
      // Assigned something that is not a constructor argument: the property
      // does not correspond to a slot, so never strip it.
      propToParams.set(prop, new Set());
      continue;
    }
    const param = stmt.value.name;
    if (!propToParams.has(prop)) propToParams.set(prop, new Set());
    propToParams.get(prop)!.add(param);
    if (!paramToProps.has(param)) paramToProps.set(param, new Set());
    paramToProps.get(param)!.add(prop);
  }

  for (const [prop, ps] of propToParams) {
    if (ps.size !== 1) continue;
    const param = [...ps][0]!;
    if (paramToProps.get(param)!.size !== 1) continue;
    out.add(prop);
  }
  return out;
}

/**
 * Magnitude bits a bigint state field gets: `num2bin-le8` is a fixed 8-byte
 * little-endian SIGN-MAGNITUDE word, so bytes 0..6 plus the low 7 bits of byte
 * 7 carry the magnitude and 0x80 of byte 7 carries the sign.
 */
const STATE_BIGINT_MAGNITUDE_LIMIT = 1n << 63n;

/**
 * Reject a MUTABLE bigint property initialised beyond the 8-byte state word.
 *
 * The state section writes every bigint field with OP_NUM2BIN 8, which cannot
 * represent a magnitude of 2^63 or more. Nothing used to check: the compiler
 * stamped `encoding: "num2bin-le8"` on the field and carried the initializer
 * verbatim, the SDK wrote the low 8 bytes of it into the deployed state
 * section, and the covenant then rebuilt the continuation with its own
 * OP_NUM2BIN 8 — which produces different bytes — so hash256(outputs) never
 * matched and the UTXO was permanently unspendable. It deployed cleanly, with
 * no diagnostic at compile time or deploy time.
 *
 * This catches the statically-known half. Values that only exist at call time
 * are stopped by the SDK serializer (`encodeNum2Bin`, runar-sdk/src/state.ts).
 *
 * READONLY properties are deliberately exempt: they are baked into the locking
 * script as script-number pushes, never into the state section, and BSV script
 * numbers are arbitrary-precision after Genesis.
 */
function checkStateBigintMagnitude(prop: ANFProperty): void {
  if (prop.readonly) return;
  if (prop.type !== 'bigint' && prop.type !== 'int') return;
  const v = prop.initialValue;
  if (typeof v !== 'bigint') return;
  if (v < STATE_BIGINT_MAGNITUDE_LIMIT && v > -STATE_BIGINT_MAGNITUDE_LIMIT) return;

  throw new Error(
    `Cannot compile state property '${prop.name}' initialised to ${v}: it does ` +
    `not fit the fixed 8-byte sign-magnitude state word (magnitude must be ` +
    `< 2^63). Reduce the value, or make the property readonly if it is a ` +
    `constant rather than state.`,
  );
}

/** Extract a literal value from an Expression for ANFProperty.initialValue. */
function extractLiteralValue(expr: Expression): string | bigint | boolean | undefined {
  switch (expr.kind) {
    case 'bigint_literal':
      return expr.value;
    case 'bool_literal':
      return expr.value;
    case 'bytestring_literal':
      return expr.value;
    case 'unary_expr':
      if (expr.op === '-' && expr.operand.kind === 'bigint_literal') {
        return -expr.operand.value;
      }
      return undefined;
    case 'call_expr':
      // `toByteString('<hex>')` IS the ByteStringLiteral production (see
      // spec/grammar.md section 11 and the peer check in 02-validate.ts).
      // UNWRAP it so `initialValue` holds the bare value, byte-identical to
      // what the bare `'<hex>'` spelling produces. Without this the validator
      // would accept the property and this function would return `undefined`
      // for it -- silently DROPPING the default rather than storing a call
      // node. Literal argument only.
      if (
        expr.callee.kind === 'identifier' && expr.callee.name === 'toByteString'
        && expr.args.length === 1 && expr.args[0]!.kind === 'bytestring_literal'
      ) {
        return expr.args[0]!.value;
      }
      return undefined;
    default:
      return undefined;
  }
}

// ---------------------------------------------------------------------------
// Methods
// ---------------------------------------------------------------------------

function lowerMethods(contract: ContractNode): ANFMethod[] {
  const result: ANFMethod[] = [];

  // Single source of truth for "does this method (transitively) mutate
  // state, emit outputs, or use the preimage?" Shared with the artifact
  // assembler so ABI declarations cannot drift from ANF auto-injection.
  const sideEffects = computeSideEffectSummary(contract);

  // Issue #109: readonly fields carrying a `/** @embedAlways */` directive
  // must survive DCE into the locking script. A readonly field no method
  // references lowers to no `load_prop`, so no constructor slot is emitted
  // and the field's deploy-time bytes vanish. We inject a `load_prop` + a
  // `@ref:` alias (the exact shape the `const _bind = this.field;` idiom
  // produces) into the first public method's body — the alias keeps the
  // `load_prop` alive through dead-binding DCE, and stack lowering threads
  // the pushed value through and cleans it up (OP_NIP) at method end. One
  // slot in the deployed script suffices; every spending branch shares it.
  const embedFields = contract.properties.filter(p => p.readonly && p.embedAlways);
  let embedInjected = false;

  // Lower constructor
  const ctorCtx = new LoweringContext(contract, sideEffects);
  ctorCtx.liftUntrustedInputs = true;
  ctorCtx.setMethodParamTypes(contract.constructor.params);
  ctorCtx.arrayPlan = arrayPlanOf(contract.constructor.body);
  lowerStatements(contract.constructor.body, ctorCtx);
  result.push({
    name: 'constructor',
    params: lowerParams(contract.constructor.params),
    body: ctorCtx.bindings,
    isPublic: false,
  });

  // Lower each method
  for (const method of contract.methods) {
    const methodCtx = new LoweringContext(contract, sideEffects);
    methodCtx.liftUntrustedInputs = method.visibility !== 'public';
    methodCtx.setMethodParamTypes(method.params);
    // Issue #123: non-default @sighash mode drives the OP_PUSH_TX binding flag
    // for any checkPreimage (auto-injected below, or a manual call) in this method.
    if (method.sighashType !== undefined && method.sighashType !== SIGHASH_DEFAULT) {
      methodCtx.sighashFlag = method.sighashType;
    }
    // Ports #170: a non-default @bindingVariant selects the compact 'all'
    // binding for every checkPreimage in this method (auto-injected or manual).
    if (method.bindingVariant === 'all') {
      methodCtx.bindingVariant = 'all';
    }

    // Register the declared param NAMES so a bare identifier resolves to
    // `load_param` before falling through to `load_prop` (issue #130). Without
    // this, a param whose name collides with a mutable state property lowered
    // to the stale deserialized property value instead of the witness param.
    // Explicit `this.x` is unaffected: it lowers via lowerMemberExpr, which
    // always emits `load_prop` regardless of param registration.
    for (const p of method.params) {
      methodCtx.addParam(p.name);
      // N-016: a private helper's parameter is not part of any ABI, so one that
      // shadows a property is bound under the collision-proof local name. (A
      // PUBLIC parameter keeps its ABI name; stack lowering reserves its slot.)
      // N-360: a public one the body REASSIGNS is renamed too — its rebinding
      // is merged out of an `if` by name, where a property result of the same
      // name would capture it. The ABI keeps the source name either way.
      if (
        methodCtx.isProperty(p.name) &&
        (method.visibility === 'private' || statementsReassign(method.body, p.name))
      ) {
        methodCtx.renamePrivateParam(p.name);
      }
    }

    if (contract.parentClass === 'StatefulSmartContract' && method.visibility === 'public') {
      // Continuation requirements come from the side-effect summary,
      // which walks the private-method call graph. A public method that
      // calls a private helper which mutates state or emits an output
      // must therefore inject the same continuation params as if the
      // public body did so directly.
      const effects = sideEffects.get(method.name) ?? { mutatesState: false, hasStateOutput: false, hasDataOutput: false, usesPreimage: false, callsRequireOutputP2PKH: false, requiresOutputP2PKHZero: false, callsExtractPrevOutputScript: false };
      // N-038: under a SINGLE base the change output is not committed, so
      // the method takes no `_changePKH` / `_changeAmount`.
      const shape = continuationShape(effects, method.sighashType);
      const needsChangeOutput = shape.includesChange;

      // Register implicit parameters (with types, so the method-scoped
      // type table — issue #34 — knows them for byte-type analysis).
      if (needsChangeOutput) {
        methodCtx.addParam('_changePKH', 'Ripemd160');
        methodCtx.addParam('_changeAmount', 'bigint');
      }
      // Single-output continuation needs _newAmount to allow changing the UTXO satoshis.
      // Multi-output (addOutput) methods already specify amounts explicitly per output.
      // Methods that emit only data outputs (no addOutput) still run the single-output
      // continuation path for their state continuation, so they also need _newAmount.
      const needsNewAmount = shape.needsNewAmount;
      if (needsNewAmount) {
        methodCtx.addParam('_newAmount', 'bigint');
      }
      methodCtx.addParam('txPreimage', 'SigHashPreimage');

      // Issue #123: the declared per-method sighash mode (default ALL|FORKID).
      // Drives BOTH the OP_PUSH_TX binding flag (so the derived sig re-computes
      // the tx sighash under this mode) AND the runtime preimage-type assert.
      // N-101: the prologue is emitted by `stateful-scaffold.ts`, which the
      // `--ir` scaffolding check re-derives it from.
      const sighashMode = method.sighashType ?? SIGHASH_DEFAULT;
      const stateProps = contract.properties.filter(p => p.kind === 'property' && !p.readonly);
      emitStatefulPrologue(methodCtx, sighashMode, stateProps.length > 0, methodCtx.bindingVariant);

      // Issue #109: preserve @embedAlways fields at the first user-statement
      // position (after the checkPreimage/deserialize preamble), mirroring
      // where a `const _bind = this.field;` idiom would sit.
      if (!embedInjected && embedFields.length > 0) {
        emitEmbedAlwaysPreservation(methodCtx, embedFields);
        embedInjected = true;
      }

      // Lower the developer's method body
      methodCtx.arrayPlan = arrayPlanOf(method.body);
      lowerStatements(method.body, methodCtx);

      // Determine state continuation type and emit it (N-101: the
      // continuation is emitted by `stateful-scaffold.ts`, see the
      // continuation-hash reference there).
      const addOutputRefs = methodCtx.getAddOutputRefs();
      const addDataOutputRefs = methodCtx.getAddDataOutputRefs();
      // Gate the continuation assertion on the same shape used for
      // param injection. Both must agree or the deployed locking
      // script will not match the ABI's declared parameter list.
      //
      // Private-helper outputs ARE seen here: a public method that
      // delegates `addOutput` / `addRawOutput` / `addDataOutput` to a
      // private helper has that helper inlined into its binding stream
      // at ANF time (driven by `computeSideEffectSummary` above and
      // `inlinePrivateMethodCall`), so the helper's `add_output` /
      // `add_data_output` ANF nodes register on this context's
      // `addOutputRefs` / `addDataOutputRefs` lists before the
      // continuation hash is built. The continuation therefore commits
      // to the full runtime output set. Locked in by the all-tier
      // `private-helper-outputs` conformance fixture (its `partition`
      // and `log` methods route outputs through private helpers).
      emitStatefulContinuation(methodCtx, shape, addOutputRefs, addDataOutputRefs, methodCtx.bindsOutpoint);

      // Build augmented params list for ABI
      const augmentedParams: ParamNode[] = method.params.filter(param => !isStatefulContextParam(param));
      if (needsChangeOutput) {
        augmentedParams.push(
          { kind: 'param', name: '_changePKH', type: { kind: 'primitive_type', name: 'Ripemd160' } },
          { kind: 'param', name: '_changeAmount', type: { kind: 'primitive_type', name: 'bigint' } },
        );
      }
      if (needsNewAmount) {
        augmentedParams.push(
          { kind: 'param', name: '_newAmount', type: { kind: 'primitive_type', name: 'bigint' } },
        );
      }
      augmentedParams.push(
        { kind: 'param', name: 'txPreimage', type: { kind: 'primitive_type', name: 'SigHashPreimage' } },
      );

      // Intent-covenant intrinsic auto-injected witness params:
      // extractPrevOutputScript adds `_prevOutScript_<inputIndex>` (one per
      // distinct literal index referenced in the method); requireOutputP2PKH
      // adds a single `_serialisedOutputs`. Order follows insertion order
      // via methodScope.autoInjectedParams. Appended AFTER txPreimage so
      // unlocking scripts push them adjacent to the preimage (matches the
      // existing _changePKH / _changeAmount / _newAmount convention of
      // trailing the user args before the preimage anchor).
      const finalParams = lowerParams(augmentedParams).map(p => ({ ...p, name: methodCtx.paramSlot(p.name) }));
      for (const p of methodCtx.methodScope.autoInjectedParams) {
        finalParams.push(p);
      }

      result.push({
        name: method.name,
        params: finalParams,
        body: methodCtx.bindings,
        isPublic: true,
        ...methodSigHashType(method),
      });
    } else {
      // Issue #109: stateless public methods (and stateless contracts'
      // spending entry points) are lowered here — inject @embedAlways
      // preservation into the first PUBLIC one before its body.
      if (!embedInjected && embedFields.length > 0 && method.visibility === 'public') {
        emitEmbedAlwaysPreservation(methodCtx, embedFields);
        embedInjected = true;
      }
      methodCtx.arrayPlan = arrayPlanOf(method.body);
      lowerStatements(method.body, methodCtx);
      // Private methods can also call the intent intrinsics; capture
      // their auto-injected witness params. Public callers that inline
      // this private pick them up via the shared methodScope (see
      // inlinePrivateMethodCall), so the auto-injection registers at
      // the public method's ABI augmentation step above. The private's
      // own ABI is still informative for non-inlined callees.
      const params = lowerParams(method.params).map(p => ({ ...p, name: methodCtx.paramSlot(p.name) }));
      for (const p of methodCtx.methodScope.autoInjectedParams) {
        params.push(p);
      }
      result.push({
        name: method.name,
        params,
        body: methodCtx.bindings,
        isPublic: method.visibility === 'public',
        ...methodSigHashType(method),
      });
    }
  }

  return result;
}

/**
 * F-065 / F-088: a non-default `@sighash` mode rides on the ANF method so an
 * `--emit-ir` -> `--ir` round trip keeps the ABI's `sigHashType`. Omitted for
 * the default ALL|FORKID, which keeps every directive-free ANF unchanged.
 */
function methodSigHashType(method: MethodNode): { sigHashType?: number } {
  return method.sighashType !== undefined && method.sighashType !== SIGHASH_DEFAULT
    ? { sigHashType: method.sighashType }
    : {};
}

function lowerParams(params: ParamNode[]): ANFParam[] {
  return params.map(p => ({
    name: p.name,
    type: typeNodeToString(p.type),
  }));
}

/**
 * Issue #109: emit the DCE-surviving preservation `load_prop` for each
 * `@embedAlways` readonly field, into the given (public) method context.
 *
 * The injected `load_prop` carries `[PRESERVE]: true`, so `hasSideEffect` in
 * `optimizer/dce.ts` keeps it even though nothing references it; stack
 * lowering then emits the field's constructor-slot placeholder and NIPs the
 * unused value off the stack at method end. The field's bytes therefore
 * remain in the deployed locking script for downstream recovery.
 *
 * This used to emit an alias pair instead — the `load_prop` plus a
 * `load_const("@ref:<t>")` whose only job was to make the `load_prop` look
 * referenced. That survives ONE DCE sweep but not the fixed-point loop in
 * `optimizer/dce.ts`: sweep 1 drops the now-unreferenced alias, sweep 2 then
 * drops the `load_prop` it was protecting, and both halves vanish. Marking the
 * node itself does not depend on a referencing binding surviving. Mirrors the
 * Zig reference (`compilers/zig/src/passes/anf_lower.zig`).
 */
function emitEmbedAlwaysPreservation(ctx: LoweringContext, fields: PropertyNode[]): void {
  for (const field of fields) {
    ctx.emit({ kind: 'load_prop', name: field.name, [PRESERVE]: true });
  }
}

// ---------------------------------------------------------------------------
// Lowering context: manages temp variable generation
// ---------------------------------------------------------------------------

/**
 * Per-method bookkeeping shared by a public method's top-level
 * LoweringContext and every sub-context it spawns (if/else, ternary,
 * inlined private bodies). Tracks the witness parameters that the
 * intent-covenant intrinsics (extractPrevOutputScript,
 * requireOutputP2PKH) auto-inject into the method's ABI regardless of
 * which nested scope the intrinsic call lives in. Mirrors Go's
 * methodScopeT.
 */
class MethodScope {
  /** Append-only, insertion order. */
  readonly autoInjectedParams: ANFParam[] = [];
  /** Dedup set keyed by param name. */
  private readonly autoInjectedSet: Set<string> = new Set();

  /** Idempotent — second call with the same name is a no-op. */
  recordAutoInjectedParam(name: string, type: string): void {
    if (this.autoInjectedSet.has(name)) return;
    this.autoInjectedSet.add(name);
    this.autoInjectedParams.push({ name, type });
  }

  /**
   * N-046 / N-047: the last `<name>@<n>` suffix handed out in this method.
   * Shared by every sub-context and inlined helper body, so each shadowing
   * declaration of the method gets a distinct binding name.
   */
  private shadowSeq = 0;

  nextShadowName(name: string): string {
    this.shadowSeq += 1;
    return `${name}@${this.shadowSeq}`;
  }

  /**
   * F-0167: the binding names declared by each inlined helper body being
   * lowered (innermost last), and every binding name an inlined body that has
   * already been left declared in this method. A helper that ends on a named
   * local hands the caller that local's NAME as the call's value, and the
   * helper's scope is gone by the time a second inline in the same expression
   * declares the same name, so `this.h(a) + this.h(b)` read the second binding
   * twice. A declaration in an inlined body is therefore renamed when a
   * FINISHED inlined body already bound its name. A body's names join the set
   * only when the body is left, so sibling scopes inside one body keep their
   * names, and a helper inlined once keeps its IR.
   */
  readonly inlinedBodies: Set<string>[] = [];
  readonly inlinedBindingNames: Set<string> = new Set();
}

/** N-047: the caller scope saved around an inlined helper body. */
interface InlinedScopeState {
  scopeRenames: Map<string, string>;
  localNames: Set<string>;
  localAliases: Map<string, string>;
  loopVars: Set<string>;
  arrayPlan: ArrayLocalPlan;
  scalarArrays: Map<string, number>;
  slotlessArrays: Set<string>;
  /** F-0622: the caller's statement goes on after the helper returns. */
  currentSourceLoc: LoweringContext['currentSourceLoc'];
}

function replaceSet(target: Set<string>, source: Set<string>): void {
  target.clear();
  for (const v of source) target.add(v);
}

class LoweringContext {
  bindings: ANFBinding[] = [];
  private counter = 0;
  private readonly contract: ContractNode;
  private readonly paramNames: Set<string> = new Set();
  /**
   * Param types for the CURRENT method being lowered, keyed by name.
   * Method-scoped (not contract-scoped) so a parameter named `x` in one
   * method does not bleed into the byte-type analysis of a different
   * method's same-named local. See issue #34.
   */
  private readonly methodParamTypes: Map<string, string> = new Map();
  private readonly localNames: Set<string> = new Set();
  private readonly _addOutputRefs: string[] = [];
  private readonly _addDataOutputRefs: string[] = [];
  /**
   * Per-method state shared with all sub-contexts via the same object
   * reference, so an auto-injection that fires inside an if-branch
   * still registers on the parent method's ABI augmentation list.
   */
  methodScope: MethodScope = new MethodScope();
  /**
   * Issue #123: the declared non-default `@sighash` flag for the method being
   * lowered, so a MANUAL `checkPreimage(pre)` call (stateless / explicit) binds
   * under the same mode as the method's declared sighash. `undefined` = default
   * ALL|FORKID, keeping the pinned binding blob unchanged.
   */
  sighashFlag: number | undefined;
  /**
   * Ports #170: the method's non-default `@bindingVariant` (`'all'`), so every
   * `checkPreimage` in it, manual or auto-injected, emits the same
   * construction. `undefined` = default `'lowS'`, keeping golden ANF unchanged.
   */
  bindingVariant: BindingVariant | undefined;
  /** Maps local variable names to their current ANF binding name.
   *  Updated after if-statements that reassign locals in both branches. */
  private readonly localAliases: Map<string, string> = new Map();
  /** How the array locals of the body being lowered are bound (see array-locals.ts). */
  arrayPlan: ArrayLocalPlan = { scalar: new Set(), snapshots: new Map() };
  /** Array locals bound element by element: binding name -> element count. */
  scalarArrays: Map<string, number> = new Map();
  /** The other array locals in scope, by binding name. They have no stack slot. */
  slotlessArrays: Set<string> = new Set();
  /** N-016: private-helper params renamed because they shadow a property. */
  private readonly renamedPrivateParams: Map<string, string> = new Map();
  /** N-016: loop variables in scope whose name is a property's. */
  private readonly shadowingLoopVars: Set<string> = new Set();
  /**
   * N-046 / N-047: source name -> binding name of a declaration that reused a
   * name already bound in an enclosing scope (an outer local, a parameter, a
   * loop variable, or, inside an inlined helper, a caller local). Copied by
   * value into sub-contexts, so the rename ends with the declaring block.
   */
  private scopeRenames: Map<string, string> = new Map();
  /** N-046: source names of the loop variables in scope. */
  private readonly loopVars: Set<string> = new Set();
  /**
   * Param substitution stack used when inlining a private method's body
   * directly into this context. Entry on top is the active alias for
   * the named param. When the inlined body references that param, the
   * lowered identifier resolves to the aliased ref instead of emitting
   * a `load_param`. Stacked so nested inlines compose correctly.
   */
  private readonly paramAliasStack: Map<string, string[]> = new Map();
  /**
   * Side-effect summary shared with the assembler. Used at lowering time
   * to decide whether a `this.privateHelper(...)` call should inline its
   * body into the caller's context (so that the helper's
   * `add_output`/`add_data_output` ANF nodes register output refs on the
   * caller's continuation hash) or remain a `method_call` for stack
   * lowering to inline later.
   */
  private readonly sideEffects: SideEffectSummary | null;
  /** D25: the contract carries the hidden spent-outpoint field. */
  get bindsOutpoint(): boolean {
    return this.contract.properties.some((p) => p.name === TWIN_BINDING_FIELD);
  }
  /** Debug: source location to attach to emitted ANF bindings. */
  currentSourceLoc: { file: string; line: number; column: number } | undefined;
  /**
   * True in every context created by `subContext()` — i.e. inside an if arm,
   * a loop body, or an inlined helper's block — and false only in the context
   * a method's own body is lowered into.
   *
   * `liftBranchUpdateProps` walks `method.body` and does NOT recurse: a `loop`
   * body or a surviving `if` arm is passed through untouched. So an `if` that
   * the lift's recogniser accepts is only actually REWRITTEN when it sits at
   * method top level. `lowerIfStatement` needs the same distinction before it
   * defers to that pass, otherwise a dispatch chain one `for` deeper is
   * recognised-but-not-rewritten AND excluded from declaring its results —
   * which leaves it with no correct lowering at all.
   */
  nested = false;

  /**
   * N-202: the product of the counts of every `for` loop enclosing the block
   * this context lowers (1 at method top level). Copied unchanged into if /
   * ternary arms; a loop body gets `enclosingLoopCount * count`. The per-loop
   * MAX_LOOP_COUNT check bounds one loop; this bounds the unrolled work along a
   * nesting path, the same rule the --ir loaders apply (F-283).
   */
  enclosingLoopCount = 1;

  /**
   * R-072. `requireOutputP2PKH` emits its
   * `hash256(_serialisedOutputs) === extractOutputHash(txPreimage)` commitment
   * at most once per CONTROL-FLOW PATH — deliberately NOT on `methodScope`.
   *
   * A sub-context inherits the flag from its parent, because a commitment on a
   * dominating path really has been established by the time the nested block
   * runs. Its WRITES stay local, so an `if`'s two arms cannot latch the flag for
   * each other. Exactly one arm executes on chain, and the arm-local per-output
   * assertion only compares a substring of the spender-supplied
   * `_serialisedOutputs` witness: an arm without its own commitment constrains
   * nothing about the transaction's real outputs, and the bond it claims to
   * enforce can be satisfied by bytes the spender invented. Mirrors the Python
   * reference (`compilers/python/runar_compiler/frontend/anf_lower.py`).
   */
  didEmitHashOutputsCheck = false;

  constructor(contract: ContractNode, sideEffects: SideEffectSummary | null = null) {
    this.contract = contract;
    this.sideEffects = sideEffects;
  }

  /** Generate a fresh temporary name. */
  freshTemp(): string {
    return `t${this.counter++}`;
  }

  /** Emit a binding and return the bound name. */
  emit(value: ANFValue): string {
    const name = this.freshTemp();
    const binding: ANFBinding = { name, value };
    if (this.currentSourceLoc) binding.sourceLoc = this.currentSourceLoc;
    this.bindings.push(binding);
    return name;
  }

  /** Emit a binding with a specific name (for named variables). */
  emitNamed(name: string, value: ANFValue): void {
    const binding: ANFBinding = { name, value };
    if (this.currentSourceLoc) binding.sourceLoc = this.currentSourceLoc;
    this.bindings.push(binding);
  }

  /** Record a parameter name so we know to use load_param for it.
   *  Optionally records the param's type in the method-scoped type table. */
  addParam(name: string, type?: string): void {
    this.paramNames.add(name);
    if (type !== undefined) this.methodParamTypes.set(name, type);
  }

  /** Record the current method's parameter types in the method-scoped table.
   *  Must be called once per method/constructor before lowering its body so
   *  `getParamType` only sees THIS method's params (issue #34). */
  setMethodParamTypes(params: ParamNode[]): void {
    this.methodParamTypes.clear();
    for (const p of params) {
      this.methodParamTypes.set(p.name, typeNodeToString(p.type));
    }
  }

  /** Record a local variable name so we know it's a local ref. */
  addLocal(name: string): void {
    this.localNames.add(name);
  }

  isParam(name: string): boolean {
    return this.paramNames.has(name);
  }

  isLocal(name: string): boolean {
    return this.localNames.has(name);
  }

  /** N-360: whether `name` is the `load_param` slot of one of this method's parameters. */
  isParamSlot(name: string): boolean {
    for (const p of this.paramNames) {
      if (this.paramSlot(p) === name) return true;
    }
    return false;
  }

  /** Set the current ANF binding for a local variable (after if-statement reassignment). */
  setLocalAlias(localName: string, bindingName: string): void {
    this.localAliases.set(localName, bindingName);
  }

  /** Get the current ANF binding for a local variable, or undefined if not aliased. */
  getLocalAlias(localName: string): string | undefined {
    return this.localAliases.get(localName);
  }

  isProperty(name: string): boolean {
    return this.contract.properties.some(p => p.name === name);
  }

  /**
   * N-016: the ANF binding name for a source-level local (or loop variable, or
   * private-helper parameter) called `name`.
   *
   * Binding names and property names share one namespace downstream: stack
   * lowering resolves `load_prop x`, `update_prop x`, the state continuation
   * and an `if`'s `results` by name, so a local bound as `x` next to a
   * property `x` made `this.x` read the local. A local that shares a
   * property's name is therefore bound under `<name>@local` instead — `@`
   * appears in no surface's identifiers, so the result cannot collide with a
   * property, another local or a compiler temp. Every other name is returned
   * unchanged, which keeps the ANF of non-shadowing contracts byte-identical.
   */
  localName(name: string): string {
    const renamed = this.scopeRenames.get(name);
    if (renamed !== undefined) return renamed;
    return this.isProperty(name) ? `${name}${SHADOW_LOCAL_SUFFIX}` : name;
  }

  /**
   * N-046 / N-047: the binding name of a block-scoped declaration of `name`.
   *
   * A declaration that reuses a name already bound in an enclosing scope (an
   * outer local, a parameter, a loop variable, an inlined helper's parameter)
   * is bound under the fresh `<name>@<n>` and recorded in this scope, so it can
   * never be mistaken for a reassignment of the outer binding (if-arm
   * reconciliation matches arm bindings to outer locals BY NAME). `@` appears
   * in no surface's identifiers. A declaration that collides with nothing
   * keeps `localName(name)`, which keeps non-shadowing ANF byte-identical.
   */
  declareLocal(name: string): string {
    const inScope =
      this.scopeRenames.has(name) ||
      this.isLocal(this.localName(name)) ||
      this.isParam(name) ||
      this.getParamAlias(name) !== undefined ||
      this.loopVars.has(name) ||
      // F-0167: taken by an earlier inlined helper body in this method.
      (this.methodScope.inlinedBodies.length > 0 &&
        this.methodScope.inlinedBindingNames.has(this.localName(name)));
    let binding: string;
    if (!inScope) {
      binding = this.localName(name);
    } else {
      binding = this.methodScope.nextShadowName(name);
      this.scopeRenames.set(name, binding);
    }
    const body = this.methodScope.inlinedBodies[this.methodScope.inlinedBodies.length - 1];
    if (body !== undefined) body.add(binding);
    return binding;
  }

  /** N-046: the renamed binding of `name` in this scope, if any. */
  scopeRename(name: string): string | undefined {
    return this.scopeRenames.get(name);
  }

  /** N-046: register a loop variable (source name) as in scope. */
  addLoopVar(name: string): void {
    this.loopVars.add(name);
  }

  /**
   * N-047: enter an inlined private helper's body. The helper is its own
   * lexical scope: none of the caller's renames apply inside it, and none of
   * its locals outlive it. Returns the state `leaveInlinedScope` restores.
   */
  enterInlinedScope(): InlinedScopeState {
    const saved: InlinedScopeState = {
      scopeRenames: this.scopeRenames,
      localNames: new Set(this.localNames),
      localAliases: new Map(this.localAliases),
      loopVars: new Set(this.loopVars),
      arrayPlan: this.arrayPlan,
      scalarArrays: this.scalarArrays,
      slotlessArrays: this.slotlessArrays,
      currentSourceLoc: this.currentSourceLoc,
    };
    this.scopeRenames = new Map();
    this.scalarArrays = new Map();
    this.slotlessArrays = new Set();
    this.methodScope.inlinedBodies.push(new Set());
    return saved;
  }

  leaveInlinedScope(saved: InlinedScopeState): void {
    for (const n of this.methodScope.inlinedBodies.pop()!) this.methodScope.inlinedBindingNames.add(n);
    this.scopeRenames = saved.scopeRenames;
    replaceSet(this.localNames, saved.localNames);
    replaceSet(this.loopVars, saved.loopVars);
    this.localAliases.clear();
    for (const [k, v] of saved.localAliases) this.localAliases.set(k, v);
    this.arrayPlan = saved.arrayPlan;
    this.scalarArrays = saved.scalarArrays;
    this.slotlessArrays = saved.slotlessArrays;
    this.currentSourceLoc = saved.currentSourceLoc;
  }

  /** N-016: record a private helper's parameter that shadows a property. */
  renamePrivateParam(name: string): void {
    this.renamedPrivateParams.set(name, this.localName(name));
  }

  /** N-016: the `load_param` name a source parameter resolves to. */
  paramSlot(name: string): string {
    return this.renamedPrivateParams.get(name) ?? name;
  }

  /** N-016: register a loop variable that shadows a property in this scope. */
  addShadowingLoopVar(name: string): void {
    this.shadowingLoopVars.add(name);
  }

  isShadowingLoopVar(name: string): boolean {
    return this.shadowingLoopVars.has(name);
  }

  /** Contract property names in declaration order. */
  propertyNames(): string[] {
    return this.contract.properties.map(p => p.name);
  }

  /** F-0169: the contract's mutable (non-readonly) property names. */
  mutablePropertyNames(): string[] {
    return liftMutableProps(this.contract);
  }

  /**
   * F-0169: this context lowers a method that is not public (a private
   * helper that stays a `method_call`, or the constructor). Its parameters
   * and the properties it reads hold whatever its caller passed or stored,
   * so the lift trusts none of them (see liftSeedWritten).
   */
  liftUntrustedInputs = false;

  /** Check if name matches a private method on the contract. */
  isPrivateMethod(name: string): boolean {
    return this.contract.methods.some(m => m.name === name && m.visibility === 'private');
  }

  /** Look up a private method by name. */
  getPrivateMethod(name: string): MethodNode | undefined {
    return this.contract.methods.find(m => m.name === name && m.visibility === 'private');
  }

  /**
   * Refuse a call to a private method whose argument count does not match
   * that method's parameter count.
   *
   * R-189: typecheck resolves a BARE-IDENTIFIER call against the builtin
   * table first, while ANF lowering resolves it against the contract's
   * private methods first. A private method that shadows a builtin name with
   * a different arity — `private min(a, b, c)` called as `min(x, y)` —
   * therefore passes the arity check for `min` the BUILTIN and then lowers as
   * `min` the METHOD. Nothing forbids the shadowing.
   *
   * Downstream, params and args were zipped with `i < params.length && i <
   * args.length`, so the surplus was dropped on the floor: the extra argument
   * was evaluated and discarded, or the unbound parameter compiled to a
   * dangling reference. When the unbound parameter happened to be UNUSED the
   * contract compiled clean — an arity mismatch silently accepted. When it was
   * used, it surfaced two passes later as "method parameter 'c' is not on the
   * stack", naming a pass the author never wrote in.
   *
   * Refused here, where both counts are known, on every call form (`m(x)`,
   * `this.m(x)`, member `this.m(x)`) and for both the inlined and the
   * `method_call` lowering path.
   */
  checkPrivateCallArity(name: string, argRefs: string[]): void {
    const method = this.getPrivateMethod(name);
    if (!method) return;
    if (method.params.length === argRefs.length) return;
    throw new Error(
      `private method '${name}' expects ${method.params.length} argument(s), got ${argRefs.length}.`,
    );
  }

  /**
   * Whether a call to `name` should be ANF-inlined rather than emitted
   * as a `method_call`. True iff `name` is a private method that
   * (transitively) emits state outputs (`addOutput` / `addRawOutput`)
   * or data outputs (`addDataOutput`). Those refs MUST appear in the
   * caller's binding stream so they participate in the continuation
   * hash; without ANF-level inlining they would live in a sibling
   * ANF method and the public method's continuation hash would miss
   * them.
   *
   * Mutation-only private helpers (no output intrinsics) are
   * intentionally NOT inlined here — state mutation flows through
   * state continuity (the continuation hash reads state via
   * `get_state_script` after all mutations apply), not through
   * output refs. Keeping the existing `method_call` + stack-lowering
   * inlining path for those preserves byte-equality with the
   * pre-fix corpus on contracts that mix state-mutating helpers
   * with public methods that already mutate state directly (e.g.
   * TicTacToe).
   */
  shouldInlinePrivate(name: string): boolean {
    if (!this.sideEffects) return false;
    const method = this.getPrivateMethod(name);
    if (!method) return false;
    const effects = this.sideEffects.get(name);
    if (!effects) return false;
    // N-070: a helper that calls requireOutputP2PKH is inlined too, so the
    // `_serialisedOutputs` witness it auto-injects lands on the PUBLIC
    // method's params (and its hashOutputs commitment in the public body).
    // Left as a method_call, the param sat on the helper's own ANF method and
    // stack lowering could not find it. N-315: the same for
    // extractPrevOutputScript and its `_prevOutScript_<i>` witness.
    return (
      effects.hasStateOutput ||
      effects.hasDataOutput ||
      effects.callsRequireOutputP2PKH ||
      effects.callsExtractPrevOutputScript
    );
  }

  /** The properties a call to `name` writes, in contract declaration order. */
  propsWrittenBy(name: string): string[] {
    const written = this.sideEffects?.get(name)?.writtenProps;
    return written ? this.propertyNames().filter((p) => written.has(p)) : [];
  }

  /**
   * Push a param alias frame. Subsequent identifier lookups for `name`
   * will resolve to `aliasRef` until the matching pop. Stacked so
   * nested inlines compose: pop returns the previous frame.
   */
  pushParamAlias(name: string, aliasRef: string): void {
    const stack = this.paramAliasStack.get(name) ?? [];
    stack.push(aliasRef);
    this.paramAliasStack.set(name, stack);
  }

  popParamAlias(name: string): void {
    const stack = this.paramAliasStack.get(name);
    if (!stack || stack.length === 0) return;
    stack.pop();
    if (stack.length === 0) this.paramAliasStack.delete(name);
  }

  getParamAlias(name: string): string | undefined {
    const stack = this.paramAliasStack.get(name);
    if (!stack || stack.length === 0) return undefined;
    return stack[stack.length - 1];
  }

  /** Track an addOutput binding ref for multi-output continuation. */
  addOutputRef(ref: string): void {
    this._addOutputRefs.push(ref);
  }

  /** Get all addOutput refs collected during lowering. */
  getAddOutputRefs(): string[] {
    return this._addOutputRefs;
  }

  /** Track an addDataOutput binding ref — distinct from state outputs. */
  addDataOutputRef(ref: string): void {
    this._addDataOutputRefs.push(ref);
  }

  /** Get all addDataOutput refs collected during lowering. */
  getAddDataOutputRefs(): string[] {
    return this._addDataOutputRefs;
  }

  /** Look up the type of a method parameter by name. Returns the type string or null. */
  getParamType(name: string): string | null {
    // Restricted to the CURRENT method's parameters (issue #34). A cross-method
    // lookup poisoned the byte-type analysis when two methods shared a parameter
    // name (e.g. one method's local `x: bigint` collided with another method's
    // `x: ByteString` parameter), which flipped `result_type` to 'bytes' and
    // made stack lowering emit OP_CAT for an integer add.
    return this.methodParamTypes.get(name) ?? null;
  }

  isStatefulContextParam(name: string): boolean {
    return this.getParamType(name) === 'StatefulContext';
  }


  /** Create a sub-context for nested blocks (if/else, loops). */
  subContext(): LoweringContext {
    // Forward the side-effect summary. Without it `shouldInlinePrivate`
    // short-circuits on `!this.sideEffects` in every nested context, so a
    // `this.helper(...)` that emits an output stays a `method_call` inside an
    // `if` arm / loop body: the arm registers no output refs (so
    // `branchOutputRejectionReason` never runs), the method's continuation
    // hash omits the output — and stack lowering splices the output bytes in
    // anyway. The script then builds an output `hashOutputs` does not commit
    // to, which a spending tx is free to drop.
    const sub = new LoweringContext(this.contract, this.sideEffects);
    sub.counter = this.counter;
    // Share the parameter, local name sets, and aliases
    for (const p of this.paramNames) sub.paramNames.add(p);
    for (const [k, v] of this.methodParamTypes) sub.methodParamTypes.set(k, v);
    for (const l of this.localNames) sub.localNames.add(l);
    for (const [k, v] of this.localAliases) sub.localAliases.set(k, v);
    for (const [k, v] of this.renamedPrivateParams) sub.renamedPrivateParams.set(k, v);
    for (const v of this.shadowingLoopVars) sub.shadowingLoopVars.add(v);
    sub.scopeRenames = new Map(this.scopeRenames);
    for (const v of this.loopVars) sub.loopVars.add(v);
    sub.arrayPlan = this.arrayPlan;
    sub.scalarArrays = new Map(this.scalarArrays);
    sub.slotlessArrays = new Set(this.slotlessArrays);
    // Deep-copy the inlined-param alias stack. `inlinePrivateMethodCall`
    // pushes the caller's argument refs onto the CURRENT context before
    // lowering the private body; without this, an if arm / loop body /
    // ternary arm inside that body lowers with no aliases and falls through
    // to `load_param` naming the PRIVATE's own parameter — which resolves to
    // the CALLER's same-named parameter instead of the argument that was
    // passed in. `spec/semantics.md` §6.3 makes inlining substitution, so the
    // helper form and the hand-inlined form must compile to the same script.
    // Copied (not shared) because push/pop inside the nested block are
    // balanced there and must not disturb the parent's frames.
    for (const [k, v] of this.paramAliasStack) sub.paramAliasStack.set(k, [...v]);
    // Issue #123 / R-082: carry the method's declared @sighash mode. A manual
    // `checkPreimage(pre)` inside an if arm, a loop body or a ternary arm is
    // still a call in THIS method, so it must bind under THIS method's mode.
    // Without this the nested call lowered with `sighashFlag: undefined` and
    // `lowerCheckPreimage` appended the default ALL|FORKID flag byte to the
    // OP_PUSH_TX binding blob — while `abi.methods[].sigHashType`, which reads
    // `method.sighashType` directly, still advertised the declared mode. One
    // compile produced an artifact that contradicted itself: the SDK signs the
    // preimage under the ABI's mode, the script derives its sighash under the
    // blob's, OP_CHECKSIGVERIFY aborts, and the branch is unspendable.
    // Go's subContext already carried it; this matches it.
    sub.sighashFlag = this.sighashFlag;
    // Same inheritance for `@bindingVariant` (ports #170): a nested manual
    // checkPreimage must not fall back to lowS inside an 'all' method.
    sub.bindingVariant = this.bindingVariant;
    // Share the method scope so auto-injection from intrinsics called
    // inside the nested block bubbles up to the parent's ABI list.
    sub.methodScope = this.methodScope;
    // R-072: inherit the per-path hashOutputs commitment flag by VALUE. The
    // parent's commitment dominates this block, so it need not be repeated —
    // but a commitment emitted inside this block does not flow back out, so a
    // sibling arm cannot inherit a commitment that never runs on its path.
    sub.didEmitHashOutputsCheck = this.didEmitHashOutputsCheck;
    sub.nested = true;
    sub.enclosingLoopCount = this.enclosingLoopCount;
    return sub;
  }

  /** Sync the counter back from a sub-context. */
  syncCounter(sub: LoweringContext): void {
    this.counter = Math.max(this.counter, sub.counter);
  }
}

// ---------------------------------------------------------------------------
// Statement lowering
// ---------------------------------------------------------------------------

/** Shared empty read-set, so the common call sites allocate nothing. */
const NO_READS: ReadonlySet<string> = new Set<string>();

function lowerStatements(
  stmts: Statement[],
  ctx: LoweringContext,
  readsAfterBlock: ReadonlySet<string> = NO_READS,
): void {
  for (let i = 0; i < stmts.length; i++) {
    const stmt = stmts[i]!;

    // Early-return nesting: when an if-statement's then-block ends with a
    // return and there is no else-branch, the remaining statements after the
    // if are unreachable from the then-branch.  Nest them into the else-branch
    // so that only one value ends up on the stack (the return value from
    // whichever branch executes).  Without this, both branches produce values
    // and the stack becomes misaligned.
    if (
      stmt.kind === 'if_statement' &&
      !stmt.else &&
      i + 1 < stmts.length &&
      branchEndsWithReturn(stmt.then)
    ) {
      const remaining = stmts.slice(i + 1);
      const modifiedIf: typeof stmt = {
        ...stmt,
        else: remaining,
      };
      lowerStatement(modifiedIf, ctx, readsAfterBlock);
      return; // remaining stmts are now inside the else branch
    }

    // Only the block-forming statements need to know what the code after them
    // still reads; computing it for every statement would be quadratic for no
    // benefit.
    const readsAfter =
      stmt.kind === 'if_statement' || stmt.kind === 'for_statement'
        ? readsAfterStatement(stmts, i, readsAfterBlock)
        : NO_READS;
    lowerStatement(stmt, ctx, readsAfter);
  }
}

/**
 * The identifiers still readable once statement `index` of this block has run:
 * everything the following statements in this block read, plus whatever the
 * enclosing blocks read after this block.
 *
 * Used by `lowerIfStatement` to tell a branch-merged local that is dead after
 * the `if` (safe) from one that is still live (not representable alongside a
 * branch output — see `branchOutputRejectionReason`).
 */
function readsAfterStatement(
  stmts: Statement[],
  index: number,
  readsAfterBlock: ReadonlySet<string>,
): ReadonlySet<string> {
  const reads = new Set(readsAfterBlock);
  for (let j = index + 1; j < stmts.length; j++) {
    collectStatementReads(stmts[j]!, reads);
  }
  return reads;
}

/**
 * Collect every identifier a statement READS. The `x` in `x = expr` is a write,
 * not a read, so a plain identifier assignment target is skipped; every other
 * target form (index access, member access) can still read locals.
 */
function collectStatementReads(stmt: Statement, out: Set<string>): void {
  switch (stmt.kind) {
    case 'variable_decl':
      collectExpressionReads(stmt.init, out);
      break;

    case 'assignment':
      if (stmt.target.kind !== 'identifier') collectExpressionReads(stmt.target, out);
      collectExpressionReads(stmt.value, out);
      break;

    case 'if_statement':
      collectExpressionReads(stmt.condition, out);
      for (const s of stmt.then) collectStatementReads(s, out);
      if (stmt.else) for (const s of stmt.else) collectStatementReads(s, out);
      break;

    case 'for_statement':
      collectExpressionReads(stmt.init.init, out);
      collectExpressionReads(stmt.condition, out);
      collectStatementReads(stmt.update, out);
      for (const s of stmt.body) collectStatementReads(s, out);
      break;

    case 'return_statement':
      if (stmt.value) collectExpressionReads(stmt.value, out);
      break;

    case 'expression_statement':
      collectExpressionReads(stmt.expression, out);
      break;
  }
}

/** Collect every identifier an expression reads. */
function collectExpressionReads(expr: Expression, out: Set<string>): void {
  switch (expr.kind) {
    case 'identifier':
      out.add(expr.name);
      break;
    case 'binary_expr':
      collectExpressionReads(expr.left, out);
      collectExpressionReads(expr.right, out);
      break;
    case 'unary_expr':
      collectExpressionReads(expr.operand, out);
      break;
    case 'call_expr':
      collectExpressionReads(expr.callee, out);
      for (const a of expr.args) collectExpressionReads(a, out);
      break;
    case 'member_expr':
      collectExpressionReads(expr.object, out);
      break;
    case 'ternary_expr':
      collectExpressionReads(expr.condition, out);
      collectExpressionReads(expr.consequent, out);
      collectExpressionReads(expr.alternate, out);
      break;
    case 'index_access':
      collectExpressionReads(expr.object, out);
      collectExpressionReads(expr.index, out);
      break;
    case 'increment_expr':
    case 'decrement_expr':
      collectExpressionReads(expr.operand, out);
      break;
    case 'array_literal':
      for (const e of expr.elements) collectExpressionReads(e, out);
      break;
    default:
      // Literals and `this.x` property access read no locals.
      break;
  }
}

/** Check whether a statement list always terminates with a return_statement. */
function branchEndsWithReturn(stmts: Statement[]): boolean {
  if (stmts.length === 0) return false;
  const last = stmts[stmts.length - 1]!;
  if (last.kind === 'return_statement') return true;
  // Also handle if-else where both branches return:
  // if (A) { return X; } else { return Y; }
  if (last.kind === 'if_statement' && last.else) {
    return branchEndsWithReturn(last.then) && branchEndsWithReturn(last.else);
  }
  return false;
}

function lowerStatement(
  stmt: Statement,
  ctx: LoweringContext,
  readsAfter: ReadonlySet<string> = NO_READS,
): void {
  // Propagate source location to emitted ANF bindings
  ctx.currentSourceLoc = stmt.sourceLocation;

  switch (stmt.kind) {
    case 'variable_decl':
      lowerVariableDecl(stmt, ctx);
      break;

    case 'assignment':
      lowerAssignment(stmt, ctx);
      break;

    case 'if_statement':
      lowerIfStatement(stmt, ctx, readsAfter);
      break;

    case 'for_statement':
      lowerForStatement(stmt, ctx, readsAfter);
      break;

    case 'expression_statement':
      lowerExpressionStatement(stmt, ctx);
      break;

    case 'return_statement':
      lowerReturnStatement(stmt, ctx);
      break;
  }

  ctx.currentSourceLoc = undefined;
}

function lowerVariableDecl(
  stmt: Extract<Statement, { kind: 'variable_decl' }>,
  ctx: LoweringContext,
): void {
  if (ctx.arrayPlan.scalar.has(stmt.name)) {
    const refs = lowerArrayElements(stmt.init, ctx);
    if (refs) {
      const array = ctx.declareLocal(stmt.name);
      ctx.addLocal(array);
      bindArrayElements(array, refs, ctx);
      return;
    }
  }
  const valueRef = lowerArraySnapshot(stmt.name, stmt.init, ctx) ?? lowerExprToRef(stmt.init, ctx);
  // N-046 / N-047: a declaration reusing an enclosing binding's name is
  // alpha-renamed (see `declareLocal`).
  const slotless = isSlotlessArray(stmt.init, ctx);
  const bindingName = ctx.declareLocal(stmt.name);
  ctx.addLocal(bindingName);
  if (slotless) ctx.slotlessArrays.add(bindingName);

  // Emit a binding that aliases the variable name to the computed value.
  // We load the temp as a const reference to the computed value.
  ctx.emitNamed(bindingName, { kind: 'load_const', value: `@ref:${valueRef}` });
}

/** The plan for one body's array locals (see array-locals.ts). */
function arrayPlanOf(body: Statement[], boundParams: string[] = []): ArrayLocalPlan {
  return planArrayLocals(body, boundParams, collectExpressionReads, branchEndsWithReturn);
}

/** The binding of element `i` of a scalar array local. No identifier can spell it. */
const elementName = (array: string, i: number): string => `${array}@e${i}`;

/** The current refs of a scalar array local's elements. */
function elementRefs(array: string, count: number, ctx: LoweringContext): string[] {
  return Array.from({ length: count }, (_, i) => {
    const name = elementName(array, i);
    return ctx.getLocalAlias(name) ?? name;
  });
}

/** The binding a bare identifier names, or null if it names a parameter. */
function localBinding(name: string, ctx: LoweringContext): string | null {
  const renamed = ctx.scopeRename(name);
  if (renamed !== undefined) return renamed;
  return ctx.getParamAlias(name) !== undefined || ctx.isParam(name) ? null : ctx.localName(name);
}

/** The binding of `expr` if it names a scalar array local. */
function scalarArrayOf(expr: Expression, ctx: LoweringContext): string | null {
  const binding = expr.kind === 'identifier' ? localBinding(expr.name, ctx) : null;
  return binding !== null && ctx.scalarArrays.has(binding) ? binding : null;
}

/** Whether `expr` is an array value that gets no stack slot. */
function isSlotlessArray(expr: Expression, ctx: LoweringContext): boolean {
  if (expr.kind === 'array_literal') return true;
  const binding = expr.kind === 'identifier' ? localBinding(expr.name, ctx) : null;
  return binding !== null && (ctx.scalarArrays.has(binding) || ctx.slotlessArrays.has(binding));
}

/** The element refs of an array value, or null if they are not known here. */
function lowerArrayElements(expr: Expression, ctx: LoweringContext): string[] | null {
  if (expr.kind === 'array_literal') {
    refuseReadBeforeIncrement(expr.elements, ctx);
    return expr.elements.map((e) => lowerExprToRef(e, ctx));
  }
  const array = scalarArrayOf(expr, ctx);
  return array === null ? null : elementRefs(array, ctx.scalarArrays.get(array)!, ctx);
}

/** Bind each element of a scalar array local. */
function bindArrayElements(array: string, refs: string[], ctx: LoweringContext): void {
  refs.forEach((ref, i) => {
    const name = elementName(array, i);
    ctx.addLocal(name);
    ctx.emitNamed(name, { kind: 'load_const', value: `@ref:${ref}` });
  });
  ctx.scalarArrays.set(array, refs.length);
}

/**
 * Build an array for the local `name`, copying the elements that are locals
 * reassigned before the array is read. Null if there are none.
 */
function lowerArraySnapshot(name: string, value: Expression, ctx: LoweringContext): string | null {
  const copied = ctx.arrayPlan.snapshots.get(name);
  if (!copied) return null;
  const refs = lowerArrayElements(value, ctx);
  if (!refs) return null;
  const elements = refs.map((ref, i) => {
    const source = value.kind === 'array_literal' ? value.elements[i]! : value;
    return source.kind === 'identifier' && copied.has(source.name)
      ? ctx.emit({ kind: 'load_const', value: `@ref:${ref}` })
      : ref;
  });
  return ctx.emit({ kind: 'array_literal', elements });
}

/**
 * The element count of an array local is fixed at compile time, so a nested
 * block may not change it for the code after the block.
 */
function requireSameArrayLengths(outer: LoweringContext, block: LoweringContext): void {
  for (const array of [...outer.scalarArrays.keys()].sort()) {
    const count = outer.scalarArrays.get(array);
    const inner = block.scalarArrays.get(array);
    if (inner !== undefined && inner !== count) {
      throw new Error(
        `Array local '${sourceLocalName(array)}' has ${count} element(s) before a conditional or loop that ` +
        `assigns it ${inner}: the number of elements must be the same on every path`,
      );
    }
  }
}

/**
 * N-016: the binding a write to the bare identifier `name` rebinds — the local's
 * (possibly renamed) binding when a local of that name is in scope, otherwise
 * the name itself, exactly as before.
 */
function localTarget(name: string, ctx: LoweringContext): string {
  const local = ctx.localName(name);
  if (ctx.isLocal(local)) return local;
  // N-360: a renamed parameter is read from its slot, so it is rebound there.
  return ctx.isParam(name) ? ctx.paramSlot(name) : name;
}

/**
 * F-0170: a bare read of a local is the local's own binding NAME, and it is
 * consumed only when its parent operation is emitted, after every later
 * sibling has been lowered. A later sibling that `++`/`--`es the same local
 * rebinds that name first, so the earlier read would see the new value
 * (`x + x++`, `x += x++`, `x === x++`, `max(x, x++)`, `x + ++x`). Such an
 * expression is refused, the same in every tier. A read AFTER the update in
 * evaluation order (`x++ + x`) is correct and is not affected; neither is a
 * read through a fresh temp (a parameter, a property, an if-merged alias).
 */
const READ_BEFORE_INCREMENT_DIAGNOSTIC = (name: string): string =>
  `Local variable '${name}' is read and then changed by ++/-- later in the same expression; ` +
  `the read would see the changed value, which is not source order. ` +
  `Copy it into a separate local in an earlier statement first`;

/** Whether reading `name` lowers to the bare binding name a `++`/`--` of it rebinds. */
function isBareLocalRead(name: string, ctx: LoweringContext): boolean {
  let local: string;
  const renamed = ctx.scopeRename(name);
  if (renamed !== undefined) {
    local = renamed;
  } else if (ctx.getParamAlias(name) !== undefined || ctx.isParam(name)) {
    return false;
  } else {
    local = ctx.localName(name);
  }
  return ctx.isLocal(local) && ctx.getLocalAlias(local) === undefined && local === localTarget(name, ctx);
}

/** F-0170: refuse a bare local operand that a later sibling operand `++`/`--`es. */
function refuseReadBeforeIncrement(operands: readonly Expression[], ctx: LoweringContext): void {
  for (let i = 0; i + 1 < operands.length; i++) {
    const e = operands[i]!;
    if (e.kind !== 'identifier' || !isBareLocalRead(e.name, ctx)) continue;
    for (let j = i + 1; j < operands.length; j++) {
      if (expressionReassigns(operands[j]!, e.name)) {
        throw new Error(READ_BEFORE_INCREMENT_DIAGNOSTIC(e.name));
      }
    }
  }
}

/**
 * N-360: whether any statement writes the bare identifier `name` — an
 * assignment to it, or a `++` / `--` of it — anywhere, nested blocks included.
 */
function statementsReassign(stmts: Statement[], name: string): boolean {
  return stmts.some((s) => statementReassigns(s, name));
}

function statementReassigns(stmt: Statement, name: string): boolean {
  switch (stmt.kind) {
    case 'variable_decl':
      return expressionReassigns(stmt.init, name);
    case 'assignment':
      return (
        (stmt.target.kind === 'identifier' && stmt.target.name === name) ||
        expressionReassigns(stmt.target, name) ||
        expressionReassigns(stmt.value, name)
      );
    case 'if_statement':
      return (
        expressionReassigns(stmt.condition, name) ||
        statementsReassign(stmt.then, name) ||
        (stmt.else !== undefined && statementsReassign(stmt.else, name))
      );
    case 'for_statement':
      return (
        expressionReassigns(stmt.init.init, name) ||
        expressionReassigns(stmt.condition, name) ||
        statementReassigns(stmt.update, name) ||
        statementsReassign(stmt.body, name)
      );
    case 'return_statement':
      return stmt.value !== undefined && expressionReassigns(stmt.value, name);
    case 'expression_statement':
      return expressionReassigns(stmt.expression, name);
  }
  return false;
}

function expressionReassigns(expr: Expression, name: string): boolean {
  switch (expr.kind) {
    case 'binary_expr':
      return expressionReassigns(expr.left, name) || expressionReassigns(expr.right, name);
    case 'unary_expr':
      return expressionReassigns(expr.operand, name);
    case 'call_expr':
      return expressionReassigns(expr.callee, name) || expr.args.some((a) => expressionReassigns(a, name));
    case 'member_expr':
      return expressionReassigns(expr.object, name);
    case 'ternary_expr':
      return (
        expressionReassigns(expr.condition, name) ||
        expressionReassigns(expr.consequent, name) ||
        expressionReassigns(expr.alternate, name)
      );
    case 'index_access':
      return expressionReassigns(expr.object, name) || expressionReassigns(expr.index, name);
    case 'increment_expr':
    case 'decrement_expr':
      return (
        (expr.operand.kind === 'identifier' && expr.operand.name === name) ||
        expressionReassigns(expr.operand, name)
      );
    case 'array_literal':
      return expr.elements.some((e) => expressionReassigns(e, name));
    default:
      return false;
  }
}

/**
 * N-016 / N-046: the source spelling of a local's binding name (undoes
 * `localName` and `declareLocal`: everything from the first `@`).
 */
function sourceLocalName(bindingName: string): string {
  const at = bindingName.indexOf('@');
  return at < 0 ? bindingName : bindingName.slice(0, at);
}

function lowerAssignment(
  stmt: Extract<Statement, { kind: 'assignment' }>,
  ctx: LoweringContext,
): void {
  const target = stmt.target.kind === 'identifier' ? localTarget(stmt.target.name, ctx) : null;
  if (target !== null && ctx.scalarArrays.has(target)) {
    if (stmt.value.kind === 'ternary_expr') {
      // `k = c ? a : b` is `if (c) { k = a; } else { k = b; }`.
      const { condition, consequent, alternate } = stmt.value;
      lowerIfStatement({
        kind: 'if_statement',
        condition,
        then: [{ ...stmt, value: consequent }],
        else: [{ ...stmt, value: alternate }],
        sourceLocation: stmt.sourceLocation,
      }, ctx);
      return;
    }
    const refs = lowerArrayElements(stmt.value, ctx);
    if (!refs) {
      throw new Error(
        `Array local '${sourceLocalName(target)}' is assigned a value whose elements are not known at ` +
        `compile time: assign an array literal or another array local`,
      );
    }
    bindArrayElements(target, refs, ctx);
    return;
  }

  const snapshot = stmt.target.kind === 'identifier' ? lowerArraySnapshot(stmt.target.name, stmt.value, ctx) : null;
  const valueRef = snapshot ?? lowerExprToRef(stmt.value, ctx);

  // this.x = expr -> update_prop
  if (stmt.target.kind === 'property_access') {
    ctx.emit({ kind: 'update_prop', name: stmt.target.property, value: valueRef });
    return;
  }

  // local = expr -> re-bind (in ANF, this is just a new binding with the same name)
  if (stmt.target.kind === 'identifier') {
    ctx.emitNamed(localTarget(stmt.target.name, ctx), { kind: 'load_const', value: `@ref:${valueRef}` });
    return;
  }

  // For other targets (index access, etc.), lower the target and emit.
  // In practice, index-access assignment would need more sophisticated lowering.
  lowerExprToRef(stmt.target, ctx);
}

function lowerIfStatement(
  stmt: Extract<Statement, { kind: 'if_statement' }>,
  ctx: LoweringContext,
  readsAfter: ReadonlySet<string> = NO_READS,
): void {
  const condRef = lowerExprToRef(stmt.condition, ctx);

  // Lower then-block into sub-context
  const thenCtx = ctx.subContext();
  lowerStatements(stmt.then, thenCtx, readsAfter);
  ctx.syncCounter(thenCtx);

  // Lower else-block into sub-context
  const elseCtx = ctx.subContext();
  if (stmt.else) {
    lowerStatements(stmt.else, elseCtx, readsAfter);
  }
  ctx.syncCounter(elseCtx);
  requireSameArrayLengths(ctx, thenCtx);
  requireSameArrayLengths(ctx, elseCtx);

  // 2026-04-30 audit finding F2: when a branch contains output
  // intrinsics (addOutput / addRawOutput / addDataOutput), the
  // current implementation registered a single `ifName` as the
  // parent's addOutputRef regardless of how many outputs each branch
  // produced. That collapsed cardinality and ordering, and for
  // branches that mixed kinds it left the runtime stack
  // unbalanced (different number of bindings between then and
  // else). The fix: at the END of each branch with output refs,
  // append a cat-chain that concatenates that branch's outputs
  // (state then data, in declaration order) into a single
  // bytes-ref. Each branch then leaves exactly one item on the
  // stack — the concat — and the if-expression's value is the
  // concat of whichever branch ran. The parent's continuation hash
  // sees a single addOutputRef whose runtime value already contains
  // the correctly-ordered output bytes for the chosen branch.
  const thenOutputRefs = thenCtx.getAddOutputRefs();
  const elseOutputRefs = elseCtx.getAddOutputRefs();
  const thenDataRefs = thenCtx.getAddDataOutputRefs();
  const elseDataRefs = elseCtx.getAddDataOutputRefs();
  const branchHasOutputs =
    thenOutputRefs.length > 0 || elseOutputRefs.length > 0
    || thenDataRefs.length > 0 || elseDataRefs.length > 0;

  let thenOutputBytes = '';
  let elseOutputBytes = '';
  if (branchHasOutputs) {
    thenOutputBytes = appendBranchOutputConcat(thenCtx);
    elseOutputBytes = appendBranchOutputConcat(elseCtx);
  }

  // Branch-merged locals (2 or more). An `if` expression carries exactly ONE
  // value, so the alias trick further down can only rewire post-branch
  // references for a SINGLE merged local. With two or more — or with the arms
  // reassigning DIFFERENT locals — every later reference kept naming the
  // pre-branch binding, i.e. the dead initial value, and stack lowering then
  // registered one stackMap slot for N physical results and resolved every
  // later operand one slot off. Both faces produced a script the real
  // interpreter rejects (OP_NUM2BIN / OP_ADD landing on a pubkey) or, worse,
  // a continuation committing stale state that the off-chain interpreter
  // agreed with. Reported privately 2026-08-03; see
  // packages/runar-testing/src/__tests__/branch-merged-locals-vm.test.ts.
  //
  // Fix: give both arms the SAME result set in the SAME order by appending an
  // explicit rebind of every merged local to each arm. In an arm that already
  // reassigned the local this re-binds its own new value (stack lowering rolls
  // the slot up); in an arm that did not, it re-binds the outer value (stack
  // lowering picks a copy). Both arms then leave exactly N equally-named
  // results, which `lowerIf`'s N>=2 reconcile adopts by name — so a reference
  // after the `if` resolves to the merged value whichever branch ran.
  //
  // A local an arm reassigns only inside a NESTED `if` changes on that arm
  // just the same (X-0032), so it is appended when something reads it after this
  // `if`. An arm that emits outputs has no second result to give, so there the
  // nested names stay out and stack lowering refuses what it cannot represent.
  const directLocals = collectBranchMergedLocals(thenCtx, elseCtx, ctx);
  const mergedLocals = branchHasOutputs
    ? directLocals
    : [...directLocals, ...collectNestedMergedLocals(thenCtx, elseCtx, ctx, readsAfter, directLocals)];

  if (branchHasOutputs) {
    const reason = branchOutputRejectionReason(
      thenCtx, elseCtx, thenOutputBytes, elseOutputBytes, mergedLocals, readsAfter,
    );
    if (reason !== null) {
      throw new Error(
        `Cannot compile conditional that both declares outputs and ${reason}. ` +
        `Move the addOutput/addRawOutput/addDataOutput call after the ` +
        `if-statement.`,
      );
    }
  }

  // The `if`'s multi-result contract. Locals first, in the canonical merge
  // order both arms agree on, then the properties either arm writes, in
  // contract declaration order — so all seven tiers derive the same list from
  // the same source. `results[0]` is the deepest slot of the block.
  const armProps = new Set<string>();
  collectUpdatedProps(thenCtx.bindings, ctx, armProps);
  collectUpdatedProps(elseCtx.bindings, ctx, armProps);
  const resultNames = [
    ...mergedLocals,
    ...ctx.propertyNames().filter((name) => armProps.has(name)),
  ];

  // The result list is keyed by NAME everywhere downstream: `appendBranchResults`
  // picks the local path or the property path per entry with `props.has(name)`,
  // and 05-stack-lower's layout assertion compares the arm's top-N slot names
  // against this list. A local that shares a contract property's name therefore
  // appears TWICE — once as a merged local, once as an arm-written property —
  // and both entries take the PROPERTY path, so the local's value is silently
  // replaced by the property's. The layout assertion cannot catch it: both
  // slots are legitimately named `count`, so comparing names is satisfied by
  // coincidence.
  //
  // Refuse instead. Only the exact collision is refused — a local shadowing a
  // property is otherwise fine, and stays fine, as long as the two are not both
  // results of the same `if`.
  const shadowed = mergedLocals.filter((name) => armProps.has(name));
  if (shadowed.length > 0) {
    throw new Error(
      `Local variable '${shadowed[0]}' shadows contract property ` +
      `'this.${shadowed[0]}', and the conditional assigns both. The branch's ` +
      `result slots are identified by name, so the two cannot be told apart ` +
      `and the local's value would be silently replaced by the property's. ` +
      `Rename the local.`,
    );
  }

  // When to materialise the contract instead of leaving the arms to the
  // stack-lowerer's inference:
  //
  //   - two or more merged locals — the pre-existing normalisation. Kept on
  //     exactly its old trigger so the four `__merge$` goldens do not move.
  //   - any result at all when the ELSE arm carries code. This is the new
  //     case, and it is where every measured miscompile lives: one arm rebinds
  //     its local IN PLACE (net depth 0) while the other pushes a fresh slot
  //     (net +1), or an arm writes a property beside a rebound local, or the
  //     two arms write the same properties in a different order. The arms then
  //     leave different LAYOUTS, which no depth or liveness predicate can see.
  //
  // An `if` WITHOUT an else keeps the preserve-the-old-value path in `lowerIf`
  // (phase 3 copies each missing slot's same-named parent value), which already
  // produces exactly these results by construction — deliberately left intact.
  // An arm that emits outputs is excluded: its single value is the serialised
  // output bytes, and `branchOutputRejectionReason` above already refuses every
  // combination that would need a second result.
  //
  // EXCLUDED: an `if` that `liftBranchUpdateProps` will rewrite. That pass
  // (deep-review finding C20) turns a conditional-property-assignment chain —
  // `if (p==0) { this.c0 = v } else if (p==1) { this.c1 = v } ... else
  // { assert(false) }` — into one flat single-valued `if` per property plus a
  // top-level `update_prop`, so the surviving `if`s carry no property result
  // and need no declaration. Appending the normalisation block first would
  // ALSO silently disable that pass: its recogniser requires the arm's last
  // binding to be the `update_prop` with everything before it side-effect
  // free, and the block adds a second `update_prop` behind it. TicTacToe's
  // position dispatch is exactly that shape, and losing the lift there
  // produced an unspendable `move` script.
  //
  // The exclusion must be exactly "the lift WILL rewrite this `if`", and that
  // is narrower than "the lift's recogniser accepts this `if`" in TWO ways.
  // Both gaps were live defects: the shape fell through the exclusion AND
  // through the rewrite, so it declared no results and got no flattening, and
  // stack lowering fell back to inference that puts the property's STALE slot
  // on top. `lowerGetStateScript` resolves properties by name through
  // `findDepth`, which returns the TOPMOST slot, so the continuation committed
  // the pre-call value and the UTXO was permanently unspendable.
  //
  //   1. `liftBranchUpdateProps` only rewrites chains of TWO OR MORE branches.
  //      `collectUpdateBranches` returns a ONE-element list for the
  //      `isAssertFalseElse` path, so `if (n > 0n) { this.count = ... } else
  //      { assert(false) }` — the idiomatic guard — was recognised, excluded,
  //      and then left alone.
  //   2. `liftBranchUpdateProps` only walks `method.body`, and passes `loop`
  //      bodies and surviving `if` arms through untouched. The same chain one
  //      `for` deeper, or nested in another arm, is recognised at every depth
  //      by `lowerIfStatement` but rewritten at none.
  //
  // Gating on `!ctx.nested` closes (2) byte-neutrally: every `if` the lift
  // actually rewrites today is a top-level binding of `method.body`, so no
  // currently-lifted chain changes behaviour, and the nested ones that were
  // silently broken now take the declared-results path like any other `if`.
  //
  // A chain's DEEPEST `if` is never at top level, so it now declares results
  // and carries a normalisation block — which is why `collectUpdateBranches`
  // strips a declared block before matching (see `stripDeclaredResults`). The
  // enclosing chain is still recognised and still lifted, and the lift
  // discards the inner node (block and all), so the chain's bytes do not move.
  const lifted = collectUpdateBranches(condRef, thenCtx.bindings, elseCtx.bindings, liftWrittenNames(ctx.bindings, ctx.mutablePropertyNames(),
    liftSeedWritten(ctx.liftUntrustedInputs, ctx.mutablePropertyNames())));
  const willBeLifted = !ctx.nested && lifted !== null && lifted.length >= 2;
  const declaresResults =
    !branchHasOutputs &&
    !willBeLifted &&
    (mergedLocals.length >= 2 || (resultNames.length >= 1 && elseCtx.bindings.length > 0));

  if (declaresResults) {
    appendBranchResults(thenCtx, resultNames, armProps);
    ctx.syncCounter(thenCtx);
    appendBranchResults(elseCtx, resultNames, armProps);
    ctx.syncCounter(elseCtx);
  }

  const ifName = ctx.emit({
    kind: 'if',
    cond: condRef,
    then: thenCtx.bindings,
    else: elseCtx.bindings,
    ...(declaresResults ? { results: resultNames } : {}),
  });

  if (branchHasOutputs) {
    // F-0251: the concats above were minted after the arms' counters were
    // synced. Sync again so no later temporary reuses one of their names.
    ctx.syncCounter(thenCtx);
    ctx.syncCounter(elseCtx);
    // Register the if's value once with the parent's continuation
    // tracker. Both state and data bytes from the chosen branch are
    // already concatenated into this single ref in declaration order.
    //
    // CRITICAL: pick the right tracker. If either branch produces a
    // STATE output (addOutput / addRawOutput), the parent must take
    // the multi-output continuation path, so we register as a state
    // output ref. If neither branch produces a state output and at
    // least one branch produces a data output, we register as a DATA
    // output ref so the parent keeps its single-output
    // `computeStateOutput` continuation and the data-output bytes
    // splice in BETWEEN the state output and the change output.
    //
    // Without this distinction, a stateful method whose branch
    // contains only `addDataOutput` was forced onto the multi-output
    // path — silently dropping the canonical state continuation and
    // producing an incorrect hashOutputs commitment.
    const branchHasStateOutput =
      thenOutputRefs.length > 0 || elseOutputRefs.length > 0;
    if (branchHasStateOutput) {
      ctx.addOutputRef(ifName);
    } else {
      ctx.addDataOutputRef(ifName);
    }
  }

  // If both branches end by reassigning the same single local variable,
  // alias that variable to the if-expression result so that subsequent
  // references resolve to the branch output, not the dead initial value.
  //
  // Skipped when the arms were normalised above: there the `if` DECLARES its
  // results, and each one keeps its OWN name through the reconcile in
  // `lowerIf`. Aliasing here would point every merged local at the single
  // if-binding name — the last result slot — so N-1 of them would silently
  // read the wrong value.
  if (!declaresResults) {
    const thenLast = thenCtx.bindings[thenCtx.bindings.length - 1];
    const elseLast = elseCtx.bindings[elseCtx.bindings.length - 1];
    if (thenLast && elseLast &&
        thenLast.name === elseLast.name &&
        ctx.isLocal(thenLast.name) && !ctx.slotlessArrays.has(thenLast.name)) {
      ctx.setLocalAlias(thenLast.name, ifName);
    }
  }
}

/**
 * Append the canonical result block to one arm of an if-statement: a copy of
 * every declared result, in the declared order, rebound under its own name.
 *
 * This is what makes the `if` node's `results` contract true rather than
 * hoped-for. After it, the arm's top `results.length` slots ARE the results,
 * in `results` order, whichever arm ran and whichever of them this arm
 * actually assigned.
 *
 * Done in two passes on purpose. The first pass copies each live value to a
 * fresh branch-local temp; the second rebinds each result from its temp. That
 * makes the arm's stack effect exactly +N regardless of which results this
 * particular arm reassigned:
 *
 *   - pass 1 always COPIES. For a LOCAL, `@ref:<local>` resolves to the arm's
 *     own new value if it rebound one, else to the enclosing scope's value,
 *     and either way stack lowering picks (never rolls) it, because a declared
 *     result is in `outerProtectedRefs`. For a PROPERTY, `load_prop` picks the
 *     arm's updated slot when the arm wrote it, and otherwise the enclosing
 *     value (or the deploy-time placeholder when the property has never been
 *     on the stack).
 *   - pass 2 always CONSUMES, because the temps are bound in this arm and this
 *     is their last use, so each rolls into place.
 *
 * A single-pass `<result> = @ref:<result>` cannot do this: the same protection
 * that stops an arm from rolling away a still-needed parent slot also forces a
 * copy when the arm is rebinding its OWN value, so arms that assigned
 * different results ended up at different depths with the results in different
 * orders — which is exactly what `lowerIf`'s reconcile compares.
 *
 * Semantically a no-op for the off-chain ANF interpreters in all seven SDKs:
 * every binding is an ordinary read-then-write of a value the arm already
 * holds, so they need no knowledge of `results` at all.
 */
function appendBranchResults(
  branchCtx: LoweringContext,
  resultNames: string[],
  props: ReadonlySet<string>,
): void {
  resultNames.forEach((name, i) => {
    branchCtx.emitNamed(
      `${MERGED_LOCAL_TEMP_PREFIX}${i}`,
      props.has(name)
        ? { kind: 'load_prop', name }
        : { kind: 'load_const', value: `@ref:${name}` },
    );
  });
  resultNames.forEach((name, i) => {
    const temp = `${MERGED_LOCAL_TEMP_PREFIX}${i}`;
    if (props.has(name)) {
      branchCtx.emit({ kind: 'update_prop', name, value: temp });
    } else {
      branchCtx.emitNamed(name, { kind: 'load_const', value: `@ref:${temp}` });
    }
  });
}

/**
 * The locals from the enclosing scope that either arm of an if-statement
 * reassigns, in a canonical order both arms can agree on: the then-arm's
 * reassignments in order of last rebind, then the else-only ones in the same
 * order.
 *
 * Only names the PARENT already knows as locals count — `ctx.subContext()`
 * copies `localNames` by value, so a `let` declared inside a branch never
 * reaches the parent's set and is correctly excluded (it is not live after
 * the if).
 */
function collectBranchMergedLocals(
  thenCtx: LoweringContext,
  elseCtx: LoweringContext,
  ctx: LoweringContext,
): string[] {
  const lastRebindOrder = (branch: LoweringContext): string[] => {
    const seen = new Map<string, number>();
    branch.bindings.forEach((b, i) => {
      // N-360: a reassigned parameter merges like a local (by its slot name).
      // An array without a slot has nothing to merge, and nothing reads it after
      // the `if` (array-locals.ts would have made it scalar).
      if (ctx.slotlessArrays.has(b.name)) return;
      if (ctx.isLocal(b.name) || ctx.isParamSlot(b.name)) seen.set(b.name, i);
    });
    return [...seen.entries()].sort((a, b) => a[1] - b[1]).map(([name]) => name);
  };
  const merged = lastRebindOrder(thenCtx);
  for (const name of lastRebindOrder(elseCtx)) {
    if (!merged.includes(name)) merged.push(name);
  }
  return merged;
}

/**
 * X-0032: the locals an arm reassigns only inside an `if` nested in it, at any
 * depth, and that are read after this `if`. In the order their first nested
 * reassignment appears, then-arm first.
 *
 * Left out of the results, such a local's new value was one of the slots the
 * stack lowerer trims as dead, and later reads took an earlier copy.
 *
 * Only live names are listed: one nothing reads again needs no result, and
 * listing it would grow the script for nothing.
 *
 * What a loop body assigns directly is not listed, also in a nested arm: stack
 * lowering updates that slot in place (F-0130).
 */
function collectNestedMergedLocals(
  thenCtx: LoweringContext,
  elseCtx: LoweringContext,
  ctx: LoweringContext,
  readsAfter: ReadonlySet<string>,
  directLocals: readonly string[],
): string[] {
  const nested: string[] = [];
  const visit = (bindings: readonly ANFBinding[], inNestedArm: boolean): void => {
    for (const { name, value } of bindings) {
      if (value.kind === 'if') {
        visit(value.then, true);
        visit(value.else, true);
      } else if (value.kind === 'loop') {
        visit(value.body, false);
      } else if (
        inNestedArm &&
        (ctx.isLocal(name) || ctx.isParamSlot(name)) &&
        !ctx.slotlessArrays.has(name) &&
        readsAfter.has(sourceLocalName(name)) &&
        !directLocals.includes(name) &&
        !nested.includes(name)
      ) {
        nested.push(name);
      }
    }
  };
  visit(thenCtx.bindings, false);
  visit(elseCtx.bindings, false);
  return nested;
}

/**
 * Why an `if` whose arms declare outputs cannot be represented — or `null` when
 * it can. Returns the reason clause the diagnostic embeds.
 *
 * An `if` expression carries exactly ONE value, and when an arm emits an output
 * that value is already spoken for: it is the output bytes the continuation
 * hash consumes (`appendBranchOutputConcat`). Anything ELSE the arm leaves
 * behind breaks one of two invariants that nothing downstream enforces:
 *
 *   INV-A  the parent registers the if-expression's value as the branch's
 *          contribution to the continuation hash, so "the branch's output
 *          bytes" really means "whatever the arm's LAST binding is". A binding
 *          that lands after the output — a rebound local, a property write —
 *          silently replaces the serialized output with an unrelated value,
 *          and `drainBranchPrivateResidue` then physically drops the real
 *          output because it is no longer on top.
 *   INV-B  an arm that emits an output AND leaves any other slot the parent
 *          can still name — a property write anywhere in the arm, or a rebound
 *          local that is still read after the `if` — leaves 2+ results against
 *          the ONE stackMap name `lowerIf` registers, desyncing the parent
 *          stack by a slot from there on. `drainBranchPrivateResidue` cannot
 *          save it: it filters BY NAME and those names are all pre-`if` names.
 *
 * Neither is visible off-chain — the ANF interpreter copies branch bindings
 * back into the parent env and skips the auto-injected continuation assert
 * outright — so both shipped as permanently unspendable locking scripts.
 * Refuse at compile time rather than emit one. See
 * packages/runar-testing/src/__tests__/branch-output-terminal-value-vm.test.ts
 * for the real-Script-VM proof of each shape.
 *
 * The clauses are checked in a fixed order so all seven tiers report the same
 * reason for a source that trips more than one.
 */
function branchOutputRejectionReason(
  thenCtx: LoweringContext,
  elseCtx: LoweringContext,
  thenOutputBytes: string,
  elseOutputBytes: string,
  mergedLocals: string[],
  readsAfter: ReadonlySet<string>,
): string | null {
  // 1. Two or more merged locals: normalising them would need a multi-result
  //    `if` node, and the arms' single value is already the output concat.
  if (mergedLocals.length >= 2) {
    return `merges ${mergedLocals.length} local variables (${mergedLocals.join(', ')})`;
  }

  // 2. INV-A: the arm's terminal binding must BE its output bytes.
  const arms: Array<[string, LoweringContext, string]> = [
    ['then', thenCtx, thenOutputBytes],
    ['else', elseCtx, elseOutputBytes],
  ];
  for (const [label, branchCtx, outputBytes] of arms) {
    const last = branchCtx.bindings[branchCtx.bindings.length - 1];
    if (!last || last.name !== outputBytes) {
      return `continues past its output in the ${label}-branch`;
    }
  }

  // 3. INV-B: a property write leaves a slot the parent can still name,
  //    wherever in the arm it sits.
  const writtenProps = new Set<string>();
  for (const [, branchCtx] of arms) {
    collectUpdatedProps(branchCtx.bindings, branchCtx, writtenProps);
  }
  if (writtenProps.size > 0) {
    return `assigns contract properties (${[...writtenProps].join(', ')}) inside the branch`;
  }

  // 4. INV-B: a rebound local that survives the `if` is protected from being
  //    rolled away, so the arm ends one slot deeper than lowerIf accounts for.
  const liveMerged = mergedLocals.filter((name) => readsAfter.has(sourceLocalName(name)));
  if (liveMerged.length > 0) {
    return `reassigns local variables read after it (${liveMerged.join(', ')})`;
  }

  return null;
}

/**
 * Every property name an ANF binding list assigns, including the ones nested
 * inside an `if` arm or a `loop` body — a nested write is just as much a named
 * slot the enclosing arm leaves behind — and the ones a private method called
 * from it makes, itself or through the methods it calls. Stack lowering inlines
 * that method into the arm, so its writes are slots of the arm too: left out of
 * the declared results, the trim to them dropped the new value and the
 * continuation committed to the old one.
 */
function collectUpdatedProps(bindings: ANFBinding[], ctx: LoweringContext, out: Set<string>): void {
  for (const binding of bindings) {
    const value = binding.value;
    switch (value.kind) {
      case 'update_prop':
        out.add(value.name);
        break;
      case 'if':
        collectUpdatedProps(value.then, ctx, out);
        collectUpdatedProps(value.else, ctx, out);
        break;
      case 'loop':
        collectUpdatedProps(value.body, ctx, out);
        break;
      case 'method_call':
        for (const name of ctx.propsWrittenBy(value.method)) out.add(name);
        break;
      default:
        break;
    }
  }
}

/**
 * Concatenate a branch's collected output refs (state then data, in
 * declaration order) into a single bytes-ref appended to the
 * branch's bindings. If the branch has no outputs, emits an empty
 * `load_const` so the branch still leaves one item on the stack —
 * required to balance the if's branch shapes.
 *
 * Returns the name of the resulting binding (always a binding in
 * `branchCtx.bindings`).
 */
function appendBranchOutputConcat(branchCtx: LoweringContext): string {
  const allRefs = [
    ...branchCtx.getAddOutputRefs(),
    ...branchCtx.getAddDataOutputRefs(),
  ];
  if (allRefs.length === 0) {
    return branchCtx.emit({ kind: 'load_const', value: '' });
  }
  if (allRefs.length === 1) {
    return allRefs[0]!;
  }
  let accumulated = allRefs[0]!;
  for (let i = 1; i < allRefs.length; i++) {
    accumulated = branchCtx.emit({ kind: 'call', func: 'cat', args: [accumulated, allRefs[i]!] });
  }
  return accumulated;
}

function lowerForStatement(
  stmt: Extract<Statement, { kind: 'for_statement' }>,
  ctx: LoweringContext,
  readsAfter: ReadonlySet<string> = NO_READS,
): void {
  // Resolve the loop's compile-time shape: start value, step direction, and
  // iteration count. Rúnar requires bounded loops, so all three must be
  // statically determinable (issue #121).
  const { start, step, count } = extractLoopShape(stmt);
  // N-202: bound the PRODUCT along the nesting path, not just this loop.
  // extractLoopShape already capped `count` at MAX_LOOP_COUNT, and the
  // enclosing product was capped the same way one level up, so this
  // multiplication stays far inside Number's safe-integer range.
  const totalLoopCount = ctx.enclosingLoopCount * count;
  if (totalLoopCount > MAX_LOOP_COUNT) {
    throw new Error(
      `For loop unrolls to ${count} iterations nested inside an enclosing loop of total count ` +
        `${ctx.enclosingLoopCount}, producing ${totalLoopCount} total iterations, exceeding the ` +
        `maximum loop count of ${MAX_LOOP_COUNT}.`,
    );
  }

  // F-0028 backstop. The trip count above comes from the header alone and the
  // iterator is rebound on every lap, so a body write to it would be ignored
  // and the source's skipped lap would still run. The validator refuses this
  // with a location; `lowerToANF` is a public export, so refuse here too.
  if (findLoopVariableWrites(stmt.body, stmt.init.name).length > 0) {
    throw new Error(loopVariableReadOnlyMessage(stmt.init.name));
  }

  // Lower body into sub-context. The body repeats, so every read anywhere in
  // it is a read that happens after any given statement inside it.
  const bodyReads = new Set(readsAfter);
  for (const s of stmt.body) collectStatementReads(s, bodyReads);

  const bodyCtx = ctx.subContext();
  bodyCtx.enclosingLoopCount = totalLoopCount;
  if (ctx.isProperty(stmt.init.name)) bodyCtx.addShadowingLoopVar(stmt.init.name);
  // N-046: a loop variable reusing an enclosing binding's name is
  // alpha-renamed in the body's scope (see `declareLocal`).
  const iterVar = bodyCtx.declareLocal(stmt.init.name);
  bodyCtx.addLoopVar(stmt.init.name);
  lowerStatements(stmt.body, bodyCtx, bodyReads);
  ctx.syncCounter(bodyCtx);
  requireSameArrayLengths(ctx, bodyCtx);

  // N-006 backstop for R-127 (mirrors Go's F-005 fix). An output intrinsic in
  // the body registered its ref on bodyCtx, which is dropped here, so the
  // continuation hash would not commit to that output. Merging the refs cannot
  // work (one body name denotes N unrolled slots), so refuse. `lowerToANF` is
  // a public export, so this cannot rely on the validator having run.
  if (bodyCtx.getAddOutputRefs().length > 0 || bodyCtx.getAddDataOutputRefs().length > 0) {
    throw new Error(loopOutputIntrinsicMessage(firstOutputIntrinsic(bodyCtx.bindings) || 'addOutput'));
  }

  ctx.emit({
    kind: 'loop',
    count,
    body: bodyCtx.bindings,
    iterVar,
    start,
    step,
  });
}

/**
 * Name the source intrinsic of the first output node in `bindings`, searching
 * nested if/loop bodies, for the N-006 refusal.
 */
function firstOutputIntrinsic(bindings: readonly ANFBinding[]): string {
  for (const b of bindings) {
    const v = b.value;
    switch (v.kind) {
      case 'add_output': return 'addOutput';
      case 'add_raw_output': return 'addRawOutput';
      case 'add_data_output': return 'addDataOutput';
      case 'if': {
        const name = firstOutputIntrinsic(v.then) || firstOutputIntrinsic(v.else);
        if (name) return name;
        break;
      }
      case 'loop': {
        const name = firstOutputIntrinsic(v.body);
        if (name) return name;
        break;
      }
    }
  }
  return '';
}

/**
 * Resolve a for-statement's compile-time loop shape (issue #121).
 *
 * Supports counting-up and counting-down loops:
 *   for (let i = 0n; i < 10n; i++)     -> start 0,  step +1, count 10
 *   for (let i = 1n; i <= 3n; i++)     -> start 1,  step +1, count 3
 *   for (let i = 3n; i > 0n; i--)      -> start 3,  step -1, count 3
 *   for (let i = 3n; i >= 1n; i--)     -> start 3,  step -1, count 3
 *
 * The loop is unrolled `count` times; on iteration `i` the iterator holds
 * `start + i * step`. Start and bound must be compile-time integer literals.
 */
function extractLoopShape(
  stmt: Extract<Statement, { kind: 'for_statement' }>,
): { start: bigint; step: 1 | -1; count: number } {
  const start = extractBigIntValue(stmt.init.init);
  if (start === null) {
    throw new Error(
      'Cannot determine loop start at compile time. For-loop iterators must start at an integer literal.',
    );
  }

  if (stmt.condition.kind !== 'binary_expr') {
    throw new Error('Cannot determine loop bound at compile time. For-loop bounds must be integer literals.');
  }
  // W4 backstop. The user-facing refusal lives in `02-validate.ts`, which is
  // where a diagnostic with a source location belongs -- but `lowerToANF` is a
  // public export, so `parse()` -> `lowerToANF()` reaches here having run no
  // validator at all. Without this the count would come from `bound - start`
  // while the condition tested something else entirely, and the loop would
  // unroll more times than the source says: `i + 1n < 2n` runs once in the
  // source language and twice here. R-012 is this repo's standing lesson about
  // a check that lives in exactly one pass.
  if (
    stmt.condition.left.kind !== 'identifier' ||
    stmt.condition.left.name !== stmt.init.name
  ) {
    throw new Error(
      `For loop condition must compare the loop variable '${stmt.init.name}' to a ` +
      'compile-time constant; the left-hand side is not the iterator, so the unrolled ' +
      'trip count would not be the one the source asks for.',
    );
  }
  const op = stmt.condition.op;
  const bound = extractBigIntValue(stmt.condition.right);
  if (bound === null) {
    throw new Error('Cannot determine loop bound at compile time. For-loop bounds must be integer literals.');
  }

  const step = extractLoopStep(stmt);

  // Count = number of iterations before the condition first turns false.
  let count: bigint;
  if (step === 1) {
    if (op === '<') count = bound - start;
    else if (op === '<=') count = bound - start + 1n;
    else {
      throw new Error(
        `For loop counting up (i${'++'}) must use '<' or '<=' (got '${op}').`,
      );
    }
  } else {
    if (op === '>') count = start - bound;
    else if (op === '>=') count = start - bound + 1n;
    else {
      throw new Error(
        `For loop counting down (i--) must use '>' or '>=' (got '${op}').`,
      );
    }
  }

  // Range-check the arbitrary-precision count BEFORE narrowing it.
  // `Number(count)` silently loses precision above 2^53 and becomes `Infinity`
  // above ~1.8e308, so the unroll loop downstream used to run an astronomically
  // large — or literally infinite — number of iterations, exhausting the heap
  // rather than reporting anything. The ceiling is what actually stops it:
  // 10001 fits every machine integer there is. CL-BUG-088.
  if (count > BigInt(MAX_LOOP_COUNT)) {
    throw new Error(
      `For loop unrolls to ${count} iterations, exceeding the maximum loop count of ${MAX_LOOP_COUNT}.`,
    );
  }
  return { start, step, count: count > 0n ? Number(count) : 0 };
}

/**
 * Determine the iterator step direction (+1 / -1) from the for-statement's
 * update clause, falling back to the condition direction. Only unit steps are
 * supported; a non-unit update (e.g. `i += 2`) is out of the loop model.
 */
function extractLoopStep(
  stmt: Extract<Statement, { kind: 'for_statement' }>,
): 1 | -1 {
  const update = stmt.update;
  if (update.kind === 'expression_statement') {
    const e = update.expression;
    if (e.kind === 'increment_expr') return 1;
    if (e.kind === 'decrement_expr') return -1;
  }
  // `i += 1` / `i -= 1` reach the AST as `i = i + 1` / `i = i - 1` (zig,
  // java and go surfaces). Read the direction off the operator rather than
  // guessing it from the comparison: `while (i < 3) : (i -= 1)` never
  // terminates in the source, and taking the sign from `<` compiled it as an
  // upward three-lap loop. With the operator's sign `extractLoopShape` refuses
  // the mismatch ("counting down (i--) must use '>' or '>='"), as it does for
  // `i--` under `<` and as the Rust (R-029) and Zig tiers already did (F-0053).
  if (update.kind === 'assignment' && update.value.kind === 'binary_expr') {
    if (update.value.op === '+') return 1;
    if (update.value.op === '-') return -1;
  }
  // Fall back to the comparison direction for the effect-free no-op sentinel
  // a while-shaped frontend synthesizes when the source carries no continue
  // expression: `<`/`<=` counts up, `>`/`>=` counts down.
  if (stmt.condition.kind === 'binary_expr') {
    const op = stmt.condition.op;
    if (op === '>' || op === '>=') return -1;
  }
  return 1;
}

function extractBigIntValue(expr: Expression): bigint | null {
  if (expr.kind === 'bigint_literal') return expr.value;
  if (expr.kind === 'unary_expr' && expr.op === '-') {
    const inner = extractBigIntValue(expr.operand);
    return inner !== null ? -inner : null;
  }
  return null;
}

function lowerExpressionStatement(
  stmt: Extract<Statement, { kind: 'expression_statement' }>,
  ctx: LoweringContext,
): void {
  // F-0170: a statement `x++;` has no value, so it never needs the old-value
  // copy a postfix expression makes.
  const e = stmt.expression;
  if (e.kind === 'increment_expr') {
    lowerIncrementExpr(e, ctx, true);
    return;
  }
  if (e.kind === 'decrement_expr') {
    lowerDecrementExpr(e, ctx, true);
    return;
  }
  lowerExprToRef(e, ctx);
}

function lowerReturnStatement(
  stmt: Extract<Statement, { kind: 'return_statement' }>,
  ctx: LoweringContext,
): void {
  if (stmt.value) {
    const ref = lowerExprToRef(stmt.value, ctx);
    // If the returned ref is not the name of the last emitted binding, emit
    // an explicit load so the return value is the last (top-of-stack) binding.
    // This matters when a local variable is returned after control flow (e.g.,
    // `let count = 0n; if (...) { count += 1n; } return count;`).  Without
    // this, the last binding is the if, not `count`, so inlineMethodCall in
    // stack lowering can't find the return value.
    //
    // F-0131: an EMPTY context needs the load too. `if (c) { return r; }` with
    // `r` an outer local lowers its arm into a fresh sub-context in which
    // `lowerIdentifier` emits nothing, so without the load the arm carried no
    // value and the helper silently returned something else (always 0 in the
    // measured cases), in every tier.
    const lastBinding = ctx.bindings[ctx.bindings.length - 1];
    if (!lastBinding || lastBinding.name !== ref) {
      ctx.emit({ kind: 'load_const', value: `@ref:${ref}` });
    }
  }
}

// ---------------------------------------------------------------------------
// Expression lowering -- the heart of ANF conversion
// ---------------------------------------------------------------------------

/**
 * Lower an expression to ANF form and return the name of the temp variable
 * holding its value.
 */
function lowerExprToRef(expr: Expression, ctx: LoweringContext): string {
  switch (expr.kind) {
    case 'bigint_literal':
      return ctx.emit({ kind: 'load_const', value: expr.value });

    case 'bool_literal':
      return ctx.emit({ kind: 'load_const', value: expr.value });

    case 'bytestring_literal':
      return ctx.emit({ kind: 'load_const', value: expr.value });

    case 'identifier':
      return lowerIdentifier(expr, ctx);

    case 'property_access':
      // Explicit `this.x`: a real contract property always wins, even when a
      // method param shares the name (issue #130). Now that declared params are
      // registered, the isParam branch below must not shadow a stored property.
      if (ctx.isProperty(expr.property)) {
        return ctx.emit({ kind: 'load_prop', name: expr.property });
      }
      // this.txPreimage in StatefulSmartContract -> load_param (it's an
      // implicit injected param, not a stored property).
      if (ctx.isParam(expr.property)) {
        return ctx.emit({ kind: 'load_param', name: expr.property });
      }
      // this.x -> load_prop
      return ctx.emit({ kind: 'load_prop', name: expr.property });

    case 'member_expr':
      return lowerMemberExpr(expr, ctx);

    case 'binary_expr':
      return lowerBinaryExpr(expr, ctx);

    case 'unary_expr':
      return lowerUnaryExpr(expr, ctx);

    case 'call_expr':
      return lowerCallExpr(expr, ctx);

    case 'ternary_expr':
      return lowerTernaryExpr(expr, ctx);

    case 'index_access':
      refuseReadBeforeIncrement([expr.object, expr.index], ctx);
      return lowerIndexAccess(expr, ctx);

    case 'increment_expr':
      return lowerIncrementExpr(expr, ctx);

    case 'decrement_expr':
      return lowerDecrementExpr(expr, ctx);

    case 'array_literal': {
      refuseReadBeforeIncrement(expr.elements, ctx);
      const elementRefs = expr.elements.map(elem => lowerExprToRef(elem, ctx));
      return ctx.emit({ kind: 'array_literal', elements: elementRefs });
    }
  }
}

function lowerIdentifier(
  expr: Extract<Expression, { kind: 'identifier' }>,
  ctx: LoweringContext,
): string {
  const name = expr.name;

  // 'this' is not a value in ANF -- it's handled at the member level
  if (name === 'this') {
    return ctx.emit({ kind: 'load_const', value: '@this' });
  }

  // An array local bound element by element is rebuilt where it is read.
  const array = scalarArrayOf(expr, ctx);
  if (array !== null) {
    return ctx.emit({ kind: 'array_literal', elements: elementRefs(array, ctx.scalarArrays.get(array)!, ctx) });
  }

  // N-046 / N-047: a declaration that shadowed an enclosing binding is the
  // innermost binding of its name, ahead of params and param aliases. A
  // renamed loop variable is not a local; it is read with `load_param` like
  // every loop variable.
  const renamed = ctx.scopeRename(name);
  if (renamed !== undefined) {
    if (ctx.isLocal(renamed)) return ctx.getLocalAlias(renamed) ?? renamed;
    return ctx.emit({ kind: 'load_param', name: renamed });
  }

  // Param alias takes precedence over normal param lookup. Set when a
  // private method's body is being inlined into this context — the
  // private's param names map to the caller's arg refs.
  const aliased = ctx.getParamAlias(name);
  if (aliased !== undefined) {
    return aliased;
  }

  // Check if it's a parameter
  if (ctx.isParam(name)) {
    return ctx.emit({ kind: 'load_param', name: ctx.paramSlot(name) });
  }

  // Check if it's a local variable -- reference it directly
  // (or use its alias if reassigned by an if-statement)
  const local = ctx.localName(name);
  if (ctx.isLocal(local)) {
    return ctx.getLocalAlias(local) ?? local;
  }

  // N-016: a loop variable named like a property is the loop variable, not
  // the property (it used to fall through to `load_prop` below).
  if (ctx.isShadowingLoopVar(name)) {
    return ctx.emit({ kind: 'load_param', name: local });
  }

  // Check if it's a contract property
  if (ctx.isProperty(name)) {
    return ctx.emit({ kind: 'load_prop', name });
  }

  // Assume it's a parameter (method params are the most common case
  // and the context may not have them all registered)
  return ctx.emit({ kind: 'load_param', name });
}

function lowerMemberExpr(
  expr: Extract<Expression, { kind: 'member_expr' }>,
  ctx: LoweringContext,
): string {
  // this.x -> load_prop
  if (expr.object.kind === 'identifier' && expr.object.name === 'this') {
    return ctx.emit({ kind: 'load_prop', name: expr.property });
  }

  // SigHash.ALL etc. -> load constant
  if (expr.object.kind === 'identifier' && expr.object.name === 'SigHash') {
    const sigHashValues: Record<string, bigint> = {
      ALL: 0x01n,
      NONE: 0x02n,
      SINGLE: 0x03n,
      FORKID: 0x40n,
      ANYONECANPAY: 0x80n,
    };
    const val = sigHashValues[expr.property];
    if (val !== undefined) {
      return ctx.emit({ kind: 'load_const', value: val });
    }
  }

  if (expr.object.kind === 'identifier' &&
      ctx.isStatefulContextParam(expr.object.name) &&
      expr.property === 'txPreimage') {
    return ctx.emit({ kind: 'load_param', name: 'txPreimage' });
  }

  // General member access: lower the object, then emit a method_call placeholder
  const objRef = lowerExprToRef(expr.object, ctx);
  return ctx.emit({ kind: 'method_call', object: objRef, method: expr.property, args: [] });
}

function lowerBinaryExpr(
  expr: Extract<Expression, { kind: 'binary_expr' }>,
  ctx: LoweringContext,
): string {
  // NEW-014: `&&` and `||` SHORT-CIRCUIT. They desugar to the ternary, which
  // 05-stack-lower already emits as real OP_IF / OP_ELSE control flow:
  //
  //     a && b   ==>   a ? b : false
  //     a || b   ==>   a ? true : b
  //
  // They used to lower to `bin_op`, i.e. OP_BOOLAND / OP_BOOLOR — binary stack
  // ops, so BOTH operands were pushed and therefore both evaluated.
  // `spec/semantics.md` §3.7 licensed that with "This is safe in Rúnar because
  // all expressions are pure (no side effects beyond `assert`)". Purity is not
  // TOTALITY: the same document's §10 and §11.3 list division by zero as a
  // runtime failure, and OP_SPLIT / OP_NUM2BIN abort out of range. Evaluating
  // the operand the source skipped therefore aborted the script, and the
  // ordinary defensive guard —
  //
  //     assert(d === 0n || (100n / d) > 1n);
  //
  // — compiled to a locking script the chain rejects for exactly the input the
  // guard exists to protect, while `TestContract` (which short-circuits, like
  // every surface syntax the frontends accept) reported success. §3.9 already
  // specifies the ternary's untaken arm as unevaluated, so laziness was
  // already in the language; `&&` / `||` were the sole eager outlier.
  //
  // Only SOURCE-level `&&` / `||` desugar here. The compiler still synthesises
  // `bin_op` `&&` / `||` internally to fold if/else-chain guard conditions
  // (see `lowerIfStatement`); those operands are already-bound refs to plain
  // comparison results, so they cannot abort and stay on the cheap opcodes.
  if (expr.op === '&&' || expr.op === '||') {
    const constant: Expression = { kind: 'bool_literal', value: expr.op === '||' };
    return lowerTernaryExpr(
      {
        kind: 'ternary_expr',
        condition: expr.left,
        consequent: expr.op === '||' ? constant : expr.right,
        alternate: expr.op === '||' ? expr.right : constant,
        ...(expr.sourceLocation !== undefined ? { sourceLocation: expr.sourceLocation } : {}),
      },
      ctx,
    );
  }

  refuseReadBeforeIncrement([expr.left, expr.right], ctx);
  const leftRef = lowerExprToRef(expr.left, ctx);
  const rightRef = lowerExprToRef(expr.right, ctx);

  // D12 FE-F1: `+` (OP_CAT / OP_ADD), `===` / `!==` (OP_EQUAL / OP_NUMEQUAL)
  // and `& | ^` (byte string vs number) are lowered from the operand family
  // the TYPE CHECKER resolved and recorded on the node — never from a guess.
  const binOp: BinOp = { kind: 'bin_op', op: expr.op, left: leftRef, right: rightRef };
  if (TYPED_BINARY_OPS.has(expr.op) && requireOperandType(expr.op, expr.operandType) === 'bytes') {
    binOp.result_type = 'bytes';
  }
  return ctx.emit(binOp);
}

function lowerUnaryExpr(
  expr: Extract<Expression, { kind: 'unary_expr' }>,
  ctx: LoweringContext,
): string {
  const operandRef = lowerExprToRef(expr.operand, ctx);
  const unaryOp: ANFUnaryOp = { kind: 'unary_op', op: expr.op, operand: operandRef };
  // D12 FE-F1: see lowerBinaryExpr.
  if (expr.op === '~' && requireOperandType('~', expr.operandType) === 'bytes') {
    unaryOp.result_type = 'bytes';
  }
  return ctx.emit(unaryOp);
}

function lowerCallExpr(
  expr: Extract<Expression, { kind: 'call_expr' }>,
  ctx: LoweringContext,
): string {
  const callee = expr.callee;
  const normalizedAddOutputArgs = flattenAddOutputArgs(expr.args);
  refuseReadBeforeIncrement(expr.args, ctx);
  refuseReadBeforeIncrement(normalizedAddOutputArgs, ctx);

  // `toByteString('<hex>')` IS the ByteStringLiteral production -- see
  // spec/grammar.md section 11:
  //
  //     ByteStringLiteral = 'toByteString' '(' StringLiteral ')' ;
  //
  // so it must reach the IR as a literal, indistinguishable from the bare
  // `'<hex>'` spelling the other surfaces use. Lowering it to a `toByteString`
  // call node instead made the `.runar.rs` surface -- where a bare literal is
  // not valid Rust and this wrapper is the ONLY spelling that is both valid
  // Rust and valid Rúnar -- unable to match the one `expected-ir.json` every
  // format is compared against.
  //
  // Literal argument only. `toByteString(x)` for a non-literal `x` is not this
  // production; it stays an identity-cast call node (the typechecker types it
  // ByteString -> ByteString and stack lowering already treats it as a no-op),
  // so its behaviour is unchanged.
  if (
    callee.kind === 'identifier' && callee.name === 'toByteString'
    && expr.args.length === 1 && expr.args[0]!.kind === 'bytestring_literal'
  ) {
    return lowerExprToRef(expr.args[0]!, ctx);
  }

  // super(...) call -- emit property initializations
  if (callee.kind === 'identifier' && callee.name === 'super') {
    const argRefs = expr.args.map(arg => lowerExprToRef(arg, ctx));
    return ctx.emit({ kind: 'call', func: 'super', args: argRefs });
  }

  // assert(expr) -> flatten to assert value
  if (callee.kind === 'identifier' && callee.name === 'assert') {
    if (expr.args.length >= 1) {
      const valueRef = lowerExprToRef(expr.args[0]!, ctx);
      return ctx.emit({ kind: 'assert', value: valueRef });
    }
    // assert() with no args -- should have been caught by validator
    return ctx.emit({ kind: 'assert', value: ctx.emit({ kind: 'load_const', value: false }) });
  }

  // checkPreimage(preimage) -> special node
  if (callee.kind === 'identifier' && callee.name === 'checkPreimage') {
    if (expr.args.length >= 1) {
      const preimageRef = lowerExprToRef(expr.args[0]!, ctx);
      return ctx.emit({
        kind: 'check_preimage',
        preimage: preimageRef,
        // Issue #123: honour the method's declared @sighash on manual calls.
        ...(ctx.sighashFlag !== undefined ? { sighashFlag: ctx.sighashFlag } : {}),
        ...(ctx.bindingVariant !== undefined ? { bindingVariant: ctx.bindingVariant } : {}),
      });
    }
  }

  // extractPrevOutputScript(inputIndex_literal, expectedScriptHash) -> ByteString.
  // extractPrevOutputScript(inputIndex_literal, expectedScriptPrefixHash, prefixLen_literal) -> ByteString.
  //
  // Witness-bridge sugar (BSVM Phase 13). Auto-injects a hidden method
  // parameter named `_prevOutScript_<inputIndex>` (one per distinct index
  // in the method body), emits a hash assertion, and returns the witness
  // ref for caller substring extraction.
  //
  // 2-arg form: hash256(witness) === expectedScriptHash. Pins the full
  //   prev-output script byte-for-byte.
  // 3-arg form (Crit-2): hash256(substr(witness, 0, prefixLen)) ===
  //   expectedScriptPrefixHash. Pins the policy prefix only, leaving the
  //   pushdata tail free to vary. Required for the intent-template
  //   matching use case where each successor intent UTXO has a unique
  //   tail (BSVM Mode 3 permissionless step-in).
  if (callee.kind === 'identifier' && callee.name === 'extractPrevOutputScript') {
    // GK-GAP-013: typecheck refuses these shapes first, but `lowerToANF` is a
    // public export (R-012), so refuse here too rather than emit an empty
    // constant in place of the hash assertion.
    if (expr.args.length !== 2 && expr.args.length !== 3) {
      throw new Error(`extractPrevOutputScript: expected 2 or 3 arguments, got ${expr.args.length}`);
    }
    const idxArg = expr.args[0]!;
    if (idxArg.kind !== 'bigint_literal') {
      throw new Error('extractPrevOutputScript: inputIndex must be a bigint literal');
    }
    const idx = idxArg.value;
    const paramName = `_prevOutScript_${idx.toString()}`;
    ctx.methodScope.recordAutoInjectedParam(paramName, 'ByteString');
    ctx.addParam(paramName);
    const witnessRef = ctx.emit({ kind: 'load_param', name: paramName });
    const expectedHashRef = lowerExprToRef(expr.args[1]!, ctx);

    // Determine which bytes to hash: full witness (2-arg) or
    // prefix (3-arg). The substr happens at script-execution time;
    // the literal prefixLen is baked into the emitted Stack-IR.
    let bytesToHashRef: string;
    if (expr.args.length === 3) {
      const prefixLenArg = expr.args[2]!;
      if (prefixLenArg.kind !== 'bigint_literal') {
        throw new Error('extractPrevOutputScript: prefixLen must be a bigint literal');
      }
      const zeroRef = ctx.emit({ kind: 'load_const', value: 0n });
      const prefixLenRef = ctx.emit({ kind: 'load_const', value: prefixLenArg.value });
      bytesToHashRef = ctx.emit({
        kind: 'call', func: 'substr',
        args: [witnessRef, zeroRef, prefixLenRef],
      });
    } else {
      bytesToHashRef = witnessRef;
    }

    const actualHashRef = ctx.emit({ kind: 'call', func: 'hash256', args: [bytesToHashRef] });
    const eqRef = ctx.emit({
      kind: 'bin_op', op: '===',
      left: actualHashRef, right: expectedHashRef,
      result_type: 'bytes',
    });
    ctx.emit({ kind: 'assert', value: eqRef });
    return witnessRef;
  }

  // requireOutputP2PKH(outputIndex_literal, pubkeyHash, amount) -> void.
  // Asserts that the tx's output at outputIndex is a standard P2PKH paying
  // `amount` satoshis to `pubkeyHash`. Auto-injects `_serialisedOutputs`
  // (once per method) and emits hash256(serialisedOutputs) ==
  // extractOutputHash(txPreimage) the first time the intrinsic is called
  // on a given CONTROL-FLOW PATH. A later call on the same path skips the
  // commitment (already established there) and emits only the per-output
  // substring assertion; a call on a path the commitment does not dominate
  // emits its own (R-072 — the substring assertion alone only constrains the
  // spender-supplied witness, not the transaction).
  //
  // Byte offset of output i is i*34, which is only an output BOUNDARY when
  // every earlier output is exactly 34 bytes — and nothing in a transaction
  // makes that true. v1 therefore accepts index 0 ONLY (W2 / OutputInception);
  // see the refusal in 03-typecheck.ts for the full reasoning and the backstop
  // below for why it is stated twice.
  if (callee.kind === 'identifier' && callee.name === 'requireOutputP2PKH') {
    // GK-GAP-013: refuse, never emit an empty constant in place of the pin.
    if (expr.args.length !== 3) {
      throw new Error(`requireOutputP2PKH: expected 3 arguments, got ${expr.args.length}`);
    }
    const idxArg = expr.args[0]!;
    if (idxArg.kind !== 'bigint_literal') {
      throw new Error('requireOutputP2PKH: outputIndex must be a bigint literal');
    }
    const idx = idxArg.value;
    // W2 backstop. The user-facing refusal lives in `03-typecheck.ts`, where a
    // diagnostic carries a source location — but `lowerToANF` is a PUBLIC
    // export, so `parse()` -> `lowerToANF()` arrives here having type-checked
    // nothing, and that is the path this repo's own intent tests take. R-012 is
    // the standing lesson about a security check that lives in exactly one
    // pass. Throws rather than returning a diagnostic: in the normal pipeline
    // typecheck answers first and this is unreachable.
    if (idx !== 0n) {
      throw new Error(
        `requireOutputP2PKH: outputIndex must be 0; got ${idx.toString()}. The emitted ` +
        'assertion reads output i at byte offset i*34, which is an output boundary only ' +
        'if every earlier output is exactly 34 bytes — an attacker sizes output 0 freely ' +
        "and can put the expected P2PKH bytes inside its OP_RETURN payload at that offset.",
      );
    }

    ctx.methodScope.recordAutoInjectedParam('_serialisedOutputs', 'ByteString');
    ctx.addParam('_serialisedOutputs');

    // Emit the hashOutputs(preimage) commitment once per control-flow path
    // (R-072 — see LoweringContext.didEmitHashOutputsCheck).
    if (!ctx.didEmitHashOutputsCheck) {
      ctx.didEmitHashOutputsCheck = true;
      const serialisedRef = ctx.emit({ kind: 'load_param', name: '_serialisedOutputs' });
      const actualOutHashRef = ctx.emit({ kind: 'call', func: 'hash256', args: [serialisedRef] });
      const preimageRef = ctx.emit({ kind: 'load_param', name: 'txPreimage' });
      const expectedOutHashRef = ctx.emit({ kind: 'call', func: 'extractOutputHash', args: [preimageRef] });
      const hashEqRef = ctx.emit({
        kind: 'bin_op', op: '===',
        left: actualOutHashRef, right: expectedOutHashRef,
        result_type: 'bytes',
      });
      ctx.emit({ kind: 'assert', value: hashEqRef });
    }

    // Lower the user-supplied args (pubkeyHash, amount).
    const pubkeyHashRef = lowerExprToRef(expr.args[1]!, ctx);
    const amountRef = lowerExprToRef(expr.args[2]!, ctx);

    // Construct expected P2PKH output bytes:
    //   <amount: 8-byte LE> ‖ 0x19 0x76 0xa9 0x14 ‖ <pubkeyHash: 20 bytes> ‖ 0x88 0xac
    const eightRef = ctx.emit({ kind: 'load_const', value: 8n });
    const amountBytesRef = ctx.emit({ kind: 'call', func: 'num2bin', args: [amountRef, eightRef] });
    // 0x19 0x76 0xa9 0x14 — script length byte + OP_DUP OP_HASH160 OP_PUSH20
    const prefixRef = ctx.emit({ kind: 'load_const', value: '1976a914' });
    // 0x88 0xac — OP_EQUALVERIFY OP_CHECKSIG
    const suffixRef = ctx.emit({ kind: 'load_const', value: '88ac' });
    const cat1Ref = ctx.emit({ kind: 'call', func: 'cat', args: [amountBytesRef, prefixRef] });
    const cat2Ref = ctx.emit({ kind: 'call', func: 'cat', args: [cat1Ref, pubkeyHashRef] });
    const expectedOutputRef = ctx.emit({ kind: 'call', func: 'cat', args: [cat2Ref, suffixRef] });

    // Substring extract at idx*34 length 34, assert equal.
    const serialisedRef2 = ctx.emit({ kind: 'load_param', name: '_serialisedOutputs' });
    const offsetRef = ctx.emit({ kind: 'load_const', value: idx * 34n });
    const lengthRef = ctx.emit({ kind: 'load_const', value: 34n });
    const extractedRef = ctx.emit({ kind: 'call', func: 'substr', args: [serialisedRef2, offsetRef, lengthRef] });
    const outEqRef = ctx.emit({
      kind: 'bin_op', op: '===',
      left: extractedRef, right: expectedOutputRef,
      result_type: 'bytes',
    });
    return ctx.emit({ kind: 'assert', value: outEqRef });
  }

  // currentBlockHeight() -> bigint. Desugars to extractLocktime(this.txPreimage)
  // AND pins the locktime domain at the use site: consensus reads an
  // nLockTime >= 500000000 as a Unix timestamp, so without the pin
  // `currentBlockHeight() >= H` passes for any timestamp locktime. One pin per
  // call (a method-entry pin would refuse timestamp spends on paths that never
  // read the height). Emission order is part of the cross-tier ANF:
  //   load_param txPreimage; call extractLocktime; load_const 500000000;
  //   bin_op <; assert. The value is the extractLocktime binding.
  // Only valid in StatefulSmartContract methods (typecheck enforces).
  // The preimage resolves exactly as `this.txPreimage` does here: load_param
  // in a public method (where txPreimage is the injected param), load_prop in
  // a private helper. A load_param in an inlined helper body is the helper's
  // own last use of the caller's preimage, so stack lowering consumed it and
  // the caller's later reads failed; load_prop is copied, never consumed.
  if (callee.kind === 'identifier' && callee.name === 'currentBlockHeight') {
    const preimageRef = ctx.isParam('txPreimage')
      ? ctx.emit({ kind: 'load_param', name: 'txPreimage' })
      : ctx.emit({ kind: 'load_prop', name: 'txPreimage' });
    const heightRef = ctx.emit({ kind: 'call', func: 'extractLocktime', args: [preimageRef] });
    const thresholdRef = ctx.emit({ kind: 'load_const', value: 500000000n });
    const inDomainRef = ctx.emit({ kind: 'bin_op', op: '<', left: heightRef, right: thresholdRef });
    ctx.emit({ kind: 'assert', value: inDomainRef });
    return heightRef;
  }

  // continuationAmount() -> bigint. F-024 (R14): a read-only view of the
  // auto-injected `_newAmount` witness — the satoshis of the default
  // single-output state continuation, which the compiler has already bound to
  // `>= extractAmount(txPreimage)`. Authors use it to state stricter rules
  // (e.g. `continuationAmount() === extractAmount(this.txPreimage) + bet`).
  // `_newAmount` exists only in a public StatefulSmartContract method that
  // continues through the default continuation (it mutates state or emits a
  // data output, and never calls addOutput/addRawOutput); anywhere else —
  // private helpers, terminal methods, addOutput methods — it is refused.
  if (callee.kind === 'identifier' && callee.name === 'continuationAmount') {
    if (!ctx.isParam('_newAmount')) {
      throw new Error(CONTINUATION_AMOUNT_UNAVAILABLE);
    }
    return ctx.emit({ kind: 'load_param', name: '_newAmount' });
  }

  // asm({ body, in_arity?, out_arity? }) — parser has already normalised
  // the object-literal argument into three positional args
  // (body: bytestring_literal, in_arity: bigint_literal, out_arity:
  // bigint_literal). Lower directly to a raw_script ANF binding so the
  // bytes pass through stack-lower / emit verbatim. Phase-3 follow-ups
  // (array-body form, generic-expression form, multi-output) will reuse
  // this same ANF node with different parser shapes.
  if (callee.kind === 'identifier' && callee.name === 'asm') {
    return lowerAsmCall(expr, ctx);
  }

  // this.addOutput(satoshis, val1, val2, ...) -> special node
  if (callee.kind === 'property_access' && callee.property === 'addOutput') {
    const argRefs = normalizedAddOutputArgs.map(arg => lowerExprToRef(arg, ctx));
    const satoshis = argRefs[0]!;
    const stateValues = argRefs.slice(1);
    // D25: a bound contract's hidden last state field is the spent outpoint.
    if (ctx.bindsOutpoint) stateValues.push(emitOutpointBinding(ctx));
    const ref = ctx.emit({ kind: 'add_output', satoshis, stateValues, preimage: '' });
    ctx.addOutputRef(ref);
    return ref;
  }

  // this.addRawOutput(satoshis, scriptBytes) -> special node
  if (callee.kind === 'property_access' && callee.property === 'addRawOutput') {
    const argRefs = expr.args.map(arg => lowerExprToRef(arg, ctx));
    const satoshis = argRefs[0]!;
    const scriptBytes = argRefs[1]!;
    const ref = ctx.emit({ kind: 'add_raw_output', satoshis, scriptBytes });
    ctx.addOutputRef(ref);
    return ref;
  }

  // this.addDataOutput(satoshis, scriptBytes) -> special node. Like
  // addRawOutput in wire shape, but included in the continuation hash
  // AFTER state outputs and BEFORE the change output.
  if (callee.kind === 'property_access' && callee.property === 'addDataOutput') {
    const argRefs = expr.args.map(arg => lowerExprToRef(arg, ctx));
    const satoshis = argRefs[0]!;
    const scriptBytes = argRefs[1]!;
    const ref = ctx.emit({ kind: 'add_data_output', satoshis, scriptBytes });
    ctx.addDataOutputRef(ref);
    return ref;
  }

  // this.getStateScript() -> special node
  if (callee.kind === 'property_access' && callee.property === 'getStateScript') {
    return ctx.emit({ kind: 'get_state_script' });
  }
  // member_expr handlers for addOutput/addRawOutput/getStateScript.
  // Matches both StatefulContext param style (Go/Move: `ctx.addOutput(...)`) and
  // this-style (Python/Ruby: `this.addOutput(...)` after snake_case conversion).
  if (callee.kind === 'member_expr' &&
      callee.object.kind === 'identifier' &&
      (callee.object.name === 'this' || ctx.isStatefulContextParam(callee.object.name)) &&
      callee.property === 'addOutput') {
    const argRefs = normalizedAddOutputArgs.map(arg => lowerExprToRef(arg, ctx));
    const satoshis = argRefs[0]!;
    const stateValues = argRefs.slice(1);
    // D25: a bound contract's hidden last state field is the spent outpoint.
    if (ctx.bindsOutpoint) stateValues.push(emitOutpointBinding(ctx));
    const ref = ctx.emit({ kind: 'add_output', satoshis, stateValues, preimage: '' });
    ctx.addOutputRef(ref);
    return ref;
  }
  if (callee.kind === 'member_expr' &&
      callee.object.kind === 'identifier' &&
      (callee.object.name === 'this' || ctx.isStatefulContextParam(callee.object.name)) &&
      callee.property === 'addRawOutput') {
    const argRefs = expr.args.map(arg => lowerExprToRef(arg, ctx));
    const satoshis = argRefs[0]!;
    const scriptBytes = argRefs[1]!;
    const ref = ctx.emit({ kind: 'add_raw_output', satoshis, scriptBytes });
    ctx.addOutputRef(ref);
    return ref;
  }
  if (callee.kind === 'member_expr' &&
      callee.object.kind === 'identifier' &&
      (callee.object.name === 'this' || ctx.isStatefulContextParam(callee.object.name)) &&
      callee.property === 'addDataOutput') {
    const argRefs = expr.args.map(arg => lowerExprToRef(arg, ctx));
    const satoshis = argRefs[0]!;
    const scriptBytes = argRefs[1]!;
    const ref = ctx.emit({ kind: 'add_data_output', satoshis, scriptBytes });
    ctx.addDataOutputRef(ref);
    return ref;
  }
  if (callee.kind === 'member_expr' &&
      callee.object.kind === 'identifier' &&
      (callee.object.name === 'this' || ctx.isStatefulContextParam(callee.object.name)) &&
      callee.property === 'getStateScript') {
    return ctx.emit({ kind: 'get_state_script' });
  }

  // this.method(...) -> method_call (or inlined if the target is a
  // private method with continuation-relevant side effects).
  if (callee.kind === 'property_access') {
    const argRefs = expr.args.map(arg => lowerExprToRef(arg, ctx));
    ctx.checkPrivateCallArity(callee.property, argRefs);
    if (ctx.shouldInlinePrivate(callee.property)) {
      return inlinePrivateMethodCall(callee.property, argRefs, ctx);
    }
    return ctx.emit({
      kind: 'method_call',
      object: ctx.emit({ kind: 'load_const', value: '@this' }),
      method: callee.property,
      args: argRefs,
    });
  }
  if (callee.kind === 'member_expr' &&
      callee.object.kind === 'identifier' &&
      callee.object.name === 'this') {
    const argRefs = expr.args.map(arg => lowerExprToRef(arg, ctx));
    ctx.checkPrivateCallArity(callee.property, argRefs);
    if (ctx.shouldInlinePrivate(callee.property)) {
      return inlinePrivateMethodCall(callee.property, argRefs, ctx);
    }
    return ctx.emit({
      kind: 'method_call',
      object: ctx.emit({ kind: 'load_const', value: '@this' }),
      method: callee.property,
      args: argRefs,
    });
  }

  // Direct function call: sha256(x), checkSig(sig, pk), etc.
  // Standalone private functions (e.g., Go package-level helpers) that match a
  // contract method name are emitted as method_call so they get inlined by
  // the stack lowering pass instead of being treated as unknown builtins.
  if (callee.kind === 'identifier') {
    const argRefs = expr.args.map(arg => lowerExprToRef(arg, ctx));
    const isPrivateMethod = ctx.isPrivateMethod(callee.name);
    if (isPrivateMethod) {
      ctx.checkPrivateCallArity(callee.name, argRefs);
      if (ctx.shouldInlinePrivate(callee.name)) {
        return inlinePrivateMethodCall(callee.name, argRefs, ctx);
      }
      const thisRef = ctx.emit({ kind: 'load_const', value: '@this' });
      return ctx.emit({ kind: 'method_call', object: thisRef, method: callee.name, args: argRefs });
    }
    return ctx.emit({ kind: 'call', func: callee.name, args: argRefs });
  }

  // General call expression
  const calleeRef = lowerExprToRef(callee, ctx);
  const argRefs = expr.args.map(arg => lowerExprToRef(arg, ctx));
  return ctx.emit({ kind: 'method_call', object: calleeRef, method: 'call', args: argRefs });
}

function isStatefulContextParam(param: ParamNode): boolean {
  return param.type.kind === 'custom_type' && param.type.name === 'StatefulContext';
}

/**
 * Inline a private method's body directly into the caller's context.
 *
 * Used when the private has continuation-relevant side effects (state
 * mutation, addOutput, addRawOutput, addDataOutput) so that the
 * helper's emitted ANF nodes register output refs on the caller. This
 * is what makes the public method's continuation hash include outputs
 * declared in private helpers — without it, the helper's
 * `add_output`/`add_data_output` refs live in a sibling ANF method and
 * the public's `addOutputRefs`/`addDataOutputRefs` lists miss them, so
 * the runtime hashOutputs check would diverge from actual outputs.
 *
 * Caller's arg refs are mapped onto the private's parameter names via
 * `pushParamAlias` (except a parameter the body reassigns, which is bound
 * as a local of the helper — N-362). While the private's body lowers, any identifier
 * expression matching one of those param names resolves to the
 * caller's ref (see `lowerIdentifier`). The aliases are popped
 * afterwards so subsequent lowering in the caller's body sees its own
 * scope.
 *
 * Recursion across private helpers is forbidden by validation, so this
 * always terminates. Nested inlining (private A calls private B) works
 * naturally: when we lower A's body and hit the call to B, the same
 * `lowerCallExpr` path runs and inlines B too.
 */
/** F-024 (R14): the one diagnostic every tier emits for a misplaced continuationAmount(). */
export const CONTINUATION_AMOUNT_UNAVAILABLE =
  'continuationAmount() is only available in a public StatefulSmartContract method whose state ' +
  'continues through the default single-output continuation (it mutates state or emits a data ' +
  'output, and does not call addOutput/addRawOutput)';

function inlinePrivateMethodCall(
  methodName: string,
  argRefs: string[],
  ctx: LoweringContext,
): string {
  const method = ctx.getPrivateMethod(methodName);
  if (!method) {
    // Should not happen — caller checked shouldInlinePrivate which
    // requires the method to exist. Fall back to a method_call so the
    // stack lowering pass surfaces a clear error.
    const thisRef = ctx.emit({ kind: 'load_const', value: '@this' });
    return ctx.emit({ kind: 'method_call', object: thisRef, method: methodName, args: argRefs });
  }

  // Bind caller arg refs to the private's parameter names. N-362: a parameter
  // the body reassigns is not aliased — a write cannot rebind an alias, so the
  // helper read the caller's argument after it and the write landed on the
  // caller's same-named variable. It is bound as a local of the helper below.
  const aliasedParams: string[] = [];
  const reassignedParams: number[] = [];
  for (let i = 0; i < method.params.length && i < argRefs.length; i++) {
    const paramName = method.params[i]!.name;
    if (statementsReassign(method.body, paramName)) {
      reassignedParams.push(i);
      continue;
    }
    ctx.pushParamAlias(paramName, argRefs[i]!);
    aliasedParams.push(paramName);
  }

  // N-047: the helper body is its own lexical scope. Its locals are declared
  // against the caller's (a collision is alpha-renamed by `declareLocal`) and
  // go out of scope when it returns.
  const callerScope = ctx.enterInlinedScope();
  // N-362: `let <param> = <arg>` for each reassigned parameter (spec §6.3).
  for (const i of reassignedParams) {
    const param = method.params[i]!;
    const bindingName = ctx.declareLocal(param.name);
    ctx.addLocal(bindingName);
    ctx.emitNamed(bindingName, { kind: 'load_const', value: `@ref:${argRefs[i]!}` });
  }
  const startIndex = ctx.bindings.length;
  ctx.arrayPlan = arrayPlanOf(method.body, reassignedParams.map((i) => method.params[i]!.name));
  lowerStatements(method.body, ctx);
  ctx.leaveInlinedScope(callerScope);
  const endIndex = ctx.bindings.length;

  // Pop aliases in reverse order so nested inlines compose correctly.
  for (let i = aliasedParams.length - 1; i >= 0; i--) {
    ctx.popParamAlias(aliasedParams[i]!);
  }

  // Method's "return value" is the last binding emitted by the body.
  // Void methods (e.g., a private helper that just calls addOutput)
  // still produce a binding (the addOutput result) which the caller
  // expression-statement path will discard.
  if (endIndex > startIndex) {
    return ctx.bindings[endIndex - 1]!.name;
  }
  // R-290: the body emitted nothing, so there is no value for the caller
  // to reference.
  //
  // Refuse it. The alternative is what was here before: a `load_const "@void"`
  // sentinel that no tier's stack lowering recognises (unlike `@this`, which IS
  // special-cased). It survived pass 4 and died in pass 6's hex decoder —
  // "invalid byte: U+0040 '@'" in Go, "invalid hex string length: 5" in Rust —
  // messages that name neither the method nor the problem, and that only fire
  // because the string happens to be odd-length and non-hex. An even-length
  // sentinel would decode to zeros in the Rust decoder's
  // `from_str_radix(..).unwrap_or(0)` and reach the script.
  //
  // Reachable from source that parses, validates and type-checks: declare a public
  // method BEFORE two same-named privates. The side-effect summary resolves the
  // name through a last-wins map and caches the OUTPUT-EMITTING one, so
  // `shouldInlinePrivate` says yes; `getPrivateMethod` returns the FIRST match,
  // whose body is empty. Measured pre-fix: `--emit-ir` exit 0 with `@void` in the
  // IR, `--hex` exit 1 with the hex-decoder message.
  throw new Error(
    `private method '${methodName}' was inlined but produced no bindings, so the ` +
      `call site has no value to reference.`,
  );
}

function flattenAddOutputArgs(args: Expression[]): Expression[] {
  if (args.length === 2 && args[1]?.kind === 'array_literal') {
    return [args[0]!, ...args[1].elements];
  }
  return args;
}

/**
 * Lower an asm({...}) call (already parser-normalised to three
 * positional args (body, in_arity, out_arity)) into a single
 * `raw_script` ANF binding. The hex body passes through unchanged
 * — stack-lower decodes it and emits a `raw_bytes` StackOp, which the
 * emit pass writes verbatim. The peephole optimizer treats it as a
 * hard barrier, so adjacent bindings never fold across it.
 *
 * Diagnostics for malformed args (wrong arity, non-literal arities,
 * odd-length / non-hex body) have already been pushed by 02-validate;
 * here we defensively coerce missing values to safe defaults so a
 * downstream pass error doesn't mask the earlier validator error.
 */
function lowerAsmCall(
  expr: Extract<Expression, { kind: 'call_expr' }>,
  ctx: LoweringContext,
): string {
  const [bodyArg, inArityArg, outArityArg] = expr.args;

  const bytes =
    bodyArg && bodyArg.kind === 'bytestring_literal' ? bodyArg.value : '';
  const inArity =
    inArityArg && inArityArg.kind === 'bigint_literal' ? Number(inArityArg.value) : 0;
  const outArity =
    outArityArg && outArityArg.kind === 'bigint_literal' ? Number(outArityArg.value) : 1;

  return ctx.emit({
    kind: 'raw_script',
    bytes,
    in_arity: inArity,
    out_arity: outArity,
  });
}

/**
 * Lower one arm of a ternary, guaranteeing the arm ENDS with the binding that
 * holds its result.
 *
 * NEW-016: `lowerExprToRef` returns an existing ref without emitting anything
 * when the arm is a bare identifier — `g ? f : c === 0n` produced
 * `then: []`, an `if` arm with no bindings at all. 05-stack-lower reads an
 * arm's result off its stack effect, so a +0 arm has no result to adopt and
 * the depth reconcile padded the shortfall with an EMPTY push. The contract
 * compiled clean, `TestContract` accepted it, and the real engine rejected the
 * spend with "OP_VERIFY requires the top stack value to be truthy" over a
 * stack of `[01, ]` — the arm's `true` replaced by an empty (false) value.
 * An ordinary contract deployed to a permanently unspendable UTXO.
 *
 * Aliasing through `load_const @ref:` — the same idiom `let x = y` and the
 * increment/decrement lowerings already use — makes the arm's stack effect +1
 * and copies the parent slot instead of trying to move it. The alias is only
 * emitted when the result was NOT produced inside the arm, so every arm that
 * already ended on its own result keeps its exact bytes.
 */
function lowerTernaryArm(expr: Expression, armCtx: LoweringContext): void {
  const ref = lowerExprToRef(expr, armCtx);
  const last = armCtx.bindings[armCtx.bindings.length - 1];
  if (last === undefined || last.name !== ref) {
    armCtx.emit({ kind: 'load_const', value: `@ref:${ref}` });
  }
}

function lowerTernaryExpr(
  expr: Extract<Expression, { kind: 'ternary_expr' }>,
  ctx: LoweringContext,
): string {
  const condRef = lowerExprToRef(expr.condition, ctx);

  const thenCtx = ctx.subContext();
  lowerTernaryArm(expr.consequent, thenCtx);
  ctx.syncCounter(thenCtx);

  const elseCtx = ctx.subContext();
  lowerTernaryArm(expr.alternate, elseCtx);
  ctx.syncCounter(elseCtx);

  // N-049 backstop: an output intrinsic in an arm registered its ref on the
  // arm's sub-context, which is dropped here, so the continuation hash would
  // not commit to that output. `lowerToANF` is a public export, so this cannot
  // rely on the validator having run.
  for (const armCtx of [thenCtx, elseCtx]) {
    if (armCtx.getAddOutputRefs().length > 0 || armCtx.getAddDataOutputRefs().length > 0) {
      throw new Error(ternaryOutputIntrinsicMessage(firstOutputIntrinsic(armCtx.bindings) || 'addOutput'));
    }
  }

  return ctx.emit({
    kind: 'if',
    cond: condRef,
    then: thenCtx.bindings,
    else: elseCtx.bindings,
  });
}

function lowerIndexAccess(
  expr: Extract<Expression, { kind: 'index_access' }>,
  ctx: LoweringContext,
): string {
  const objRef = lowerExprToRef(expr.object, ctx);
  const indexRef = lowerExprToRef(expr.index, ctx);

  // Index access is lowered as a call to an internal accessor function
  return ctx.emit({
    kind: 'call',
    func: '__array_access',
    args: [objRef, indexRef],
  });
}

function lowerIncrementExpr(
  expr: Extract<Expression, { kind: 'increment_expr' }>,
  ctx: LoweringContext,
  valueDiscarded = false,
): string {
  const operandRef = lowerExprToRef(expr.operand, ctx);
  // F-0170: for a local, the operand's ref is the local's own name, which the
  // rebind below makes mean the NEW value. A postfix whose value is used
  // copies the old value to a fresh temp first and yields that temp.
  const oldRef =
    !expr.prefix && !valueDiscarded &&
    expr.operand.kind === 'identifier' && operandRef === localTarget(expr.operand.name, ctx)
      ? ctx.emit({ kind: 'load_const', value: `@ref:${operandRef}` })
      : operandRef;
  const oneRef = ctx.emit({ kind: 'load_const', value: 1n });
  const result = ctx.emit({ kind: 'bin_op', op: '+', left: operandRef, right: oneRef });

  // If the operand is a named variable, update it
  if (expr.operand.kind === 'identifier') {
    ctx.emitNamed(localTarget(expr.operand.name, ctx), { kind: 'load_const', value: `@ref:${result}` });
  }
  if (expr.operand.kind === 'property_access') {
    ctx.emit({ kind: 'update_prop', name: expr.operand.property, value: result });
  }

  // Prefix: return new value. Postfix: return original value.
  return expr.prefix ? result : oldRef;
}

function lowerDecrementExpr(
  expr: Extract<Expression, { kind: 'decrement_expr' }>,
  ctx: LoweringContext,
  valueDiscarded = false,
): string {
  const operandRef = lowerExprToRef(expr.operand, ctx);
  // F-0170: for a local, the operand's ref is the local's own name, which the
  // rebind below makes mean the NEW value. A postfix whose value is used
  // copies the old value to a fresh temp first and yields that temp.
  const oldRef =
    !expr.prefix && !valueDiscarded &&
    expr.operand.kind === 'identifier' && operandRef === localTarget(expr.operand.name, ctx)
      ? ctx.emit({ kind: 'load_const', value: `@ref:${operandRef}` })
      : operandRef;
  const oneRef = ctx.emit({ kind: 'load_const', value: 1n });
  const result = ctx.emit({ kind: 'bin_op', op: '-', left: operandRef, right: oneRef });

  // If the operand is a named variable, update it
  if (expr.operand.kind === 'identifier') {
    ctx.emitNamed(localTarget(expr.operand.name, ctx), { kind: 'load_const', value: `@ref:${result}` });
  }
  if (expr.operand.kind === 'property_access') {
    ctx.emit({ kind: 'update_prop', name: expr.operand.property, value: result });
  }

  return expr.prefix ? result : oldRef;
}

// ---------------------------------------------------------------------------
// Type inference helpers for equality semantics
// ---------------------------------------------------------------------------

/** Binary operators whose opcode depends on the operand family (FE-F1). */
const TYPED_BINARY_OPS = new Set<string>(['+', '===', '!==', '&', '|', '^']);

/** Does any operator whose lowering needs an operand type lack one? */
function hasUntypedOperator(node: unknown): boolean {
  if (Array.isArray(node)) return node.some(hasUntypedOperator);
  if (node === null || typeof node !== 'object') return false;
  const n = node as { kind?: unknown; op?: unknown; operandType?: unknown };
  if (n.operandType === undefined &&
      ((n.kind === 'binary_expr' && TYPED_BINARY_OPS.has(n.op as string)) ||
       (n.kind === 'unary_expr' && n.op === '~'))) {
    return true;
  }
  return Object.values(node).some(hasUntypedOperator);
}

/**
 * D12 FE-F1: the operand family 03-typecheck recorded on an operator node.
 * There is deliberately no fallback. The previous heuristic (`isByteTypedExpr`)
 * defaulted to numeric whenever it could not see a byte type — a ternary, a
 * helper result, `this.arr[i]`, a bitwise result, or a local built from one —
 * and compiled byte-string `+` to OP_ADD and `===` to OP_NUMEQUAL. A node
 * without the annotation was never type-checked, so it is refused.
 */
function requireOperandType(op: string, t: OperandType | undefined): OperandType {
  if (t === undefined) {
    throw new Error(
      `ANF lowering: operator '${op}' carries no operand type from the type checker; ` +
        'run typecheck() on the contract before lowerToANF() (refusing to guess byte string vs number)',
    );
  }
  return t;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function typeNodeToString(node: TypeNode): string {
  switch (node.kind) {
    case 'primitive_type':
      return node.name;
    case 'fixed_array_type':
      return `FixedArray<${typeNodeToString(node.element)}, ${node.length}>`;
    case 'custom_type':
      return node.name;
  }
}

// ---------------------------------------------------------------------------
// Post-ANF pass: lift update_prop from if-else branches
// ---------------------------------------------------------------------------
//
// Transforms if-else chains where each branch ends with update_prop into
// flat conditional assignments. This prevents phantom stack entries in
// stack lowering.
//
// Before:
//   if (pos === 0) { this.c0 = turn; }
//   else if (pos === 1) { this.c1 = turn; }
//   else { this.c4 = turn; }
//
// After:
//   this.c0 = (pos === 0) ? turn : this.c0;
//   this.c1 = (!cond0 && pos === 1) ? turn : this.c1;
//   this.c4 = (!cond0 && !cond1) ? turn : this.c4;

interface UpdateBranch {
  /** Bindings that compute this branch's condition (hoisted from nested else). */
  condSetupBindings: ANFBinding[];
  /** Temp holding this branch's local condition (null for final else). */
  condRef: string | null;
  /** Property being updated. */
  propName: string;
  /** Bindings that compute the new value (everything before update_prop in the branch). */
  valueBindings: ANFBinding[];
  /** Temp holding the new value (from the update_prop). */
  valueRef: string;
  /** N-350: location of the branch's original update_prop statement (may be absent). */
  updateLoc?: ANFBinding['sourceLoc'];
}

/**
 * An arm with its declared-results block removed.
 *
 * `appendBranchResults` adds exactly `2 * results.length` trailing bindings to
 * each arm of an `if` that declares results: K copies to `__merge$i` temps,
 * then K rebinds off those temps. Those bindings are a materialisation
 * mechanism, not program logic, and they hide the arm's real shape from this
 * pass — the second `update_prop` becomes the arm's last binding and the
 * original one lands in the "everything before must be side-effect free"
 * prefix, so the recogniser rejects the arm.
 *
 * That matters because a dispatch chain's DEEPEST `if` is nested by
 * definition, so it declares results, so its arms carry a block — and without
 * this the enclosing chain stops being recognised and TicTacToe's position
 * dispatch loses the C20 lift (an unspendable `move` script). Stripping by the
 * declared count is exact: the block's length is `results.length * 2` and it is
 * always the arm's tail.
 */
function stripDeclaredResults(
  bindings: ANFBinding[],
  results: string[] | undefined,
): ANFBinding[] {
  const n = results?.length ?? 0;
  if (n === 0) return bindings;
  return bindings.slice(0, Math.max(0, bindings.length - 2 * n));
}

/**
 * Recursively collect branches from a nested if-else chain where every
 * branch ends with exactly one update_prop.
 */
function collectUpdateBranches(
  ifCond: string,
  thenBindings: ANFBinding[],
  elseBindings: ANFBinding[],
  written: Set<string>,
): UpdateBranch[] | null {
  const thenUpdate = extractBranchUpdate(thenBindings);
  if (!thenUpdate) return null;

  const branches: UpdateBranch[] = [{
    condSetupBindings: [],
    condRef: ifCond,
    ...thenUpdate,
  }];

  if (elseBindings.length === 0) return null;

  // Check if else is another if (else-if chain)
  const lastElse = elseBindings[elseBindings.length - 1]!;
  if (lastElse.value.kind === 'if') {
    const innerIf = lastElse.value;
    const condSetup = elseBindings.slice(0, -1);
    if (!allBindingsSideEffectFree(condSetup) || !condSetupCannotAbort(condSetup, written)) return null;

    const innerBranches = collectUpdateBranches(
      innerIf.cond,
      stripDeclaredResults(innerIf.then, innerIf.results),
      stripDeclaredResults(innerIf.else, innerIf.results),
      written,
    );
    if (!innerBranches) return null;

    // Prepend condition setup to first inner branch
    innerBranches[0]!.condSetupBindings = [
      ...condSetup,
      ...innerBranches[0]!.condSetupBindings,
    ];
    branches.push(...innerBranches);
    return branches;
  }

  // Otherwise, else branch should end with update_prop (final else)
  const elseUpdate = extractBranchUpdate(elseBindings);
  if (elseUpdate) {
    branches.push({
      condSetupBindings: [],
      condRef: null,
      ...elseUpdate,
    });
    return branches;
  }

  // Handle unreachable else: assert(false) as the final else is dead code.
  // We can still transform the preceding branches — each branch's condition
  // fully guards its update, and the else path never executes.
  if (isAssertFalseElse(elseBindings)) {
    return branches;
  }

  return null;
}

function extractBranchUpdate(
  bindings: ANFBinding[],
): { propName: string; valueBindings: ANFBinding[]; valueRef: string; updateLoc?: ANFBinding['sourceLoc'] } | null {
  if (bindings.length === 0) return null;
  const last = bindings[bindings.length - 1]!;
  if (last.value.kind !== 'update_prop') return null;
  const valueBindings = bindings.slice(0, -1);
  if (!allBindingsSideEffectFree(valueBindings)) return null;
  return {
    propName: last.value.name,
    valueRef: last.value.value,
    valueBindings,
    updateLoc: last.sourceLoc,
  };
}

/**
 * Check if an else branch is just `assert(false)` — unreachable dead code
 * that acts as a safety net in position dispatch chains.
 */
function isAssertFalseElse(bindings: ANFBinding[]): boolean {
  if (bindings.length === 0) return false;
  const last = bindings[bindings.length - 1]!;
  if (last.value.kind !== 'assert') return false;

  // The assert's value should reference a binding that is load_const false
  const assertRef = last.value.value;
  const refBinding = bindings.find(b => b.name === assertRef);
  if (refBinding && refBinding.value.kind === 'load_const' && refBinding.value.value === false) {
    return true;
  }

  return false;
}

/**
 * Whether an arm prefix (or an else-if's condition setup) can be hoisted out of
 * its arm by `liftBranchUpdateProps`: every binding is a pure computation AND
 * is bound to a compiler temp.
 *
 * The temp-name half is F-0027. The lift copies these bindings under FRESH
 * temp names, so a binding named after a local or a parameter slot — a
 * reassignment such as `k = p + 5n` inside the arm — stopped rebinding that
 * name, and the excluded `if` declared no results either: code after the chain
 * read the pre-branch value on every path (a guard bypass, or an unspendable
 * method). Such a chain is not lifted; its `if` declares results like any
 * other. `t<digits>` is exactly the temp family (reserved-names.ts refuses it
 * as a source identifier).
 */
function allBindingsSideEffectFree(bindings: ANFBinding[]): boolean {
  return bindings.every(b => {
    if (!/^t[0-9]+$/.test(b.name)) return false;
    const k = b.value.kind;
    return k === 'load_prop' || k === 'load_param' || k === 'load_const' ||
           k === 'bin_op' || k === 'unary_op';
  });
}

/**
 * Binary operators that cannot fail when both operands are minimally encoded
 * numbers (or, for `===` / `!==` with `result_type: "bytes"`, any byte
 * strings: OP_EQUAL never fails), and whose result is again minimal:
 * OP_ADD / OP_SUB / OP_MUL (the number size limit is out of reach of any
 * practical spend), the comparisons, OP_BOOLAND / OP_BOOLOR. `+` on bytes is
 * OP_CAT and is not admitted.
 */
const LIFT_SAFE_BIN_OPS = new Set(['+', '-', '*', '===', '!==', '<', '>', '<=', '>=', '&&', '||']);

/** OP_NOT and OP_NEGATE: cannot fail on a minimal number, and return one. */
const LIFT_SAFE_UNARY_OPS = new Set(['!', '-']);

/**
 * A name no identifier can take: in `written`, it marks EVERY parameter as
 * rebound, so condSetupCannotAbort trusts no `load_param`.
 */
const LIFT_ALL_PARAMS = '*params';

/**
 * The `written` set a method's prefix starts from. A public method's
 * parameters are the spender's own pushes and its properties come from the
 * deserialized state, so nothing is seeded. A method that is not public (a
 * private helper that stays a `method_call`, or the constructor) receives
 * its parameters and the mutable property values from its caller, which may
 * pass a non-minimal number (`this.pick(sel, ~d)`, or `this.b = ~d` before
 * the call): every parameter and every mutable property counts as rebound.
 * Readonly properties and literals stay trusted.
 */
function liftSeedWritten(untrusted: boolean, mutable: string[]): Set<string> {
  return untrusted ? new Set([LIFT_ALL_PARAMS, ...mutable]) : new Set();
}

/** The contract's mutable (non-readonly) property names, for liftWrittenNames. */
function liftMutableProps(contract: ContractNode): string[] {
  return contract.properties.filter(p => !p.readonly).map(p => p.name);
}

/**
 * Names a method prefix may have rebound: every binding that is not a
 * compiler temp (locals, reassigned parameters, merge temps) and every
 * property an `update_prop` writes, at any depth. A `load_param` or
 * `load_prop` of such a name reads whatever was stored there, which need not
 * be a minimal number (`d = ~d`, `this.b = ~d`). A `method_call` (a private
 * helper that stays a call) can write any mutable property, so it counts as
 * writing all of `mutable`.
 */
function liftWrittenNames(bindings: ANFBinding[], mutable: string[], into: Set<string> = new Set()): Set<string> {
  for (const b of bindings) {
    if (!/^t[0-9]+$/.test(b.name)) into.add(b.name);
    const v = b.value;
    if (v.kind === 'update_prop') into.add(v.name);
    else if (v.kind === 'method_call') for (const m of mutable) into.add(m);
    else if (v.kind === 'if') {
      liftWrittenNames(v.then, mutable, into);
      liftWrittenNames(v.else, mutable, into);
    } else if (v.kind === 'loop') liftWrittenNames(v.body, mutable, into);
  }
  return into;
}

/**
 * Whether an else-if's condition setup provably cannot abort the script
 * (F-0169). The lift hoists that setup in front of the whole chain, so it runs
 * on paths where an earlier condition held and the source never evaluates it:
 * `if (d === 0n) {...} else if (100n / d > 5n) {...}` divided by zero for
 * d = 0, and `const x = ~d; ... else if (x > 5n)` fed a non-minimal number to
 * OP_GREATERTHAN. Fail-closed: every binding must be a literal, a read of a
 * parameter or property that `written` shows was not rebound before the
 * chain, or a LIFT_SAFE operator over operands bound earlier in this same
 * setup. Anything else (`/`, `%`, shifts, bitwise ops, `~`, a `@ref` alias, a
 * local, an outer temp, a call) keeps the chain un-lifted: it lowers as a
 * nested `if` with declared results, which keeps the condition inside its arm.
 */
function condSetupCannotAbort(bindings: ANFBinding[], written: Set<string>): boolean {
  const own = new Set<string>();
  for (const b of bindings) {
    const v = b.value;
    let ok: boolean;
    switch (v.kind) {
      case 'load_const':
        ok = !(typeof v.value === 'string' && v.value.startsWith('@ref:'));
        break;
      case 'load_param':
        ok = !written.has(v.name) && !written.has(LIFT_ALL_PARAMS);
        break;
      case 'load_prop':
        ok = !written.has(v.name);
        break;
      case 'bin_op':
        ok = LIFT_SAFE_BIN_OPS.has(v.op) && !(v.op === '+' && v.result_type === 'bytes') &&
             own.has(v.left) && own.has(v.right);
        break;
      case 'unary_op':
        ok = LIFT_SAFE_UNARY_OPS.has(v.op) && own.has(v.operand);
        break;
      default:
        ok = false;
    }
    if (!ok) return false;
    own.add(b.name);
  }
  return true;
}

/**
 * Find the max temp index in a binding tree (e.g. t47 → 47).
 */
function maxTempIndex(bindings: ANFBinding[]): number {
  let max = -1;
  for (const b of bindings) {
    const m = b.name.match(/^t(\d+)$/);
    if (m) max = Math.max(max, parseInt(m[1]!));
    if (b.value.kind === 'if') {
      max = Math.max(max, maxTempIndex(b.value.then), maxTempIndex(b.value.else));
    } else if (b.value.kind === 'loop') {
      max = Math.max(max, maxTempIndex(b.value.body));
    }
  }
  return max;
}

/**
 * Remap temp references in an ANF value according to a name mapping.
 *
 * Exported for the F-003 regression test in `__tests__/unknown-anf-kind.test.ts`
 * which drives the dispatch with a synthetic ANF kind to verify it throws
 * `UnknownANFKindError` instead of silently dropping the binding.
 */
export function remapValueRefs(value: ANFValue, map: Record<string, string>): ANFValue {
  const r = (ref: string) => map[ref] || ref;
  switch (value.kind) {
    case 'load_param':
    case 'load_prop':
    case 'get_state_script':
      return value;
    case 'load_const': {
      if (typeof value.value === 'string' && value.value.startsWith('@ref:')) {
        const target = value.value.slice(5);
        const remapped = map[target];
        if (remapped) return { ...value, value: `@ref:${remapped}` };
      }
      return value;
    }
    case 'bin_op':
      return { ...value, left: r(value.left), right: r(value.right) };
    case 'unary_op':
      return { ...value, operand: r(value.operand) };
    case 'call':
      return { ...value, args: value.args.map(r) };
    case 'method_call':
      return { ...value, object: r(value.object), args: value.args.map(r) };
    case 'assert':
      return { ...value, value: r(value.value) };
    case 'update_prop':
      return { ...value, value: r(value.value) };
    case 'check_preimage':
      return { ...value, preimage: r(value.preimage) };
    case 'deserialize_state':
      return { ...value, preimage: r(value.preimage) };
    case 'add_output':
      return { ...value, satoshis: r(value.satoshis), stateValues: value.stateValues.map(r), preimage: r(value.preimage) };
    case 'add_raw_output':
      return { ...value, satoshis: r(value.satoshis), scriptBytes: r(value.scriptBytes) };
    case 'add_data_output':
      return { ...value, satoshis: r(value.satoshis), scriptBytes: r(value.scriptBytes) };
    case 'if':
      return { ...value, cond: r(value.cond) };
    case 'loop':
      return value;
    case 'array_literal':
      return { ...value, elements: value.elements.map(r) };
    case 'raw_script':
      // Opaque byte span — no SSA inputs to remap.
      return value;
    default: {
      const unknown = value as { kind: string };
      throw new UnknownANFKindError(unknown.kind, 'anf-lower.remapValueRefs');
    }
  }
}

/**
 * N-261: a TERMINAL `if` carries no results. Terminal means the same thing it
 * means to 05-stack-lower's `terminalAssert`: the last binding of a public
 * method body, or recursively the last binding of an arm of a terminal `if`.
 * Each arm's final assert is the script's verdict, so nothing can read a
 * merged local afterwards — yet `lowerIfStatement` declared one for every
 * rebound local (`let k = 0n; if (c) { k = 1n; assert(a); } else { k = 2n;
 * assert(b); }`) and `appendBranchResults` put the `__merge$` block AFTER the
 * assert. The arm then no longer ended in its assert and every tier refused
 * the legal program (branch result layout mismatch / IR validation).
 *
 * Strip exactly the block `appendBranchResults` emits — N `__merge$i` copies
 * then N rebinds of the LOCAL results — and the `results` list with it. Any
 * other trailing shape (a property result's `update_prop`) is left alone and
 * stays refused downstream. Mutates in place.
 */
function dropTerminalIfResults(bindings: ANFBinding[]): void {
  const last = bindings[bindings.length - 1];
  if (!last || last.value.kind !== 'if') return;
  const node = last.value;
  const results = node.results ?? [];
  if (results.length > 0) {
    const isBlock = (arm: ANFBinding[]): boolean => {
      const n = results.length;
      if (arm.length < 2 * n) return false;
      const block = arm.slice(arm.length - 2 * n);
      return results.every((name, i) => {
        const temp = `${MERGED_LOCAL_TEMP_PREFIX}${i}`;
        const copy = block[i]!;
        const rebind = block[n + i]!;
        return copy.name === temp
          && copy.value.kind === 'load_const' && copy.value.value === `@ref:${name}`
          && rebind.name === name
          && rebind.value.kind === 'load_const' && rebind.value.value === `@ref:${temp}`;
      });
    };
    if (isBlock(node.then) && isBlock(node.else)) {
      node.then.splice(node.then.length - 2 * results.length);
      node.else.splice(node.else.length - 2 * results.length);
      delete node.results;
    }
  }
  dropTerminalIfResults(node.then);
  dropTerminalIfResults(node.else);
}

/**
 * Walk a method body and transform if-bindings whose branches all end
 * with update_prop into flat conditional assignments.
 */
function liftBranchUpdateProps(bindings: ANFBinding[], mutable: string[], untrusted: boolean): ANFBinding[] {
  let nextIdx = maxTempIndex(bindings) + 1;
  const fresh = () => `t${nextIdx++}`;

  const result: ANFBinding[] = [];
  // F-0169: names rebound by the bindings before the current one.
  const written = liftSeedWritten(untrusted, mutable);

  for (const binding of bindings) {
    if (binding.value.kind !== 'if') {
      liftWrittenNames([binding], mutable, written);
      result.push(binding);
      continue;
    }

    const ifVal = binding.value;
    // N-350: the rewrite replaces this located `if`; keep its location on the
    // shared condition temporaries, and each branch's own update statement
    // location on that branch's synthesized bindings (Java F-188 scheme).
    const ifLoc = binding.sourceLoc;
    const withLoc = (b: ANFBinding, loc: ANFBinding['sourceLoc']): ANFBinding =>
      loc ? { ...b, sourceLoc: loc } : b;
    const branches = collectUpdateBranches(
      ifVal.cond,
      stripDeclaredResults(ifVal.then, ifVal.results),
      stripDeclaredResults(ifVal.else, ifVal.results),
      written,
    );
    // Only now: the chain's own names are not part of its prefix.
    liftWrittenNames([binding], mutable, written);

    if (!branches || branches.length < 2) {
      result.push(binding);
      continue;
    }

    // --- Transform: flatten into conditional assignments ---

    // 1. Hoist condition setup bindings with fresh names
    const nameMap: Record<string, string> = {};
    const condRefs: (string | null)[] = [];

    for (const branch of branches) {
      for (const csb of branch.condSetupBindings) {
        const newName = fresh();
        nameMap[csb.name] = newName;
        result.push(withLoc({ name: newName, value: remapValueRefs(csb.value, nameMap) }, csb.sourceLoc ?? ifLoc));
      }
      condRefs.push(
        branch.condRef
          ? (nameMap[branch.condRef] || branch.condRef)
          : null,
      );
    }

    // 2. Compute effective condition for each branch
    //    Branch 0: cond0
    //    Branch k>0: !cond0 && !cond1 && ... && !cond(k-1) && cond_k
    //    Final else: !cond0 && !cond1 && ... && !cond(N-2)
    const effectiveConds: string[] = [];
    const negatedConds: string[] = [];

    for (let i = 0; i < branches.length; i++) {
      if (i === 0) {
        effectiveConds.push(condRefs[0]!);
        continue;
      }

      // Negate any prior conditions not yet negated
      for (let j = negatedConds.length; j < i; j++) {
        if (condRefs[j] === null) continue;
        const negName = fresh();
        result.push(withLoc({
          name: negName,
          value: { kind: 'unary_op', op: '!', operand: condRefs[j]! },
        }, ifLoc));
        negatedConds.push(negName);
      }

      // AND all negated conditions together
      let andRef = negatedConds[0]!;
      for (let j = 1; j < Math.min(i, negatedConds.length); j++) {
        const andName = fresh();
        result.push(withLoc({
          name: andName,
          value: { kind: 'bin_op', op: '&&', left: andRef, right: negatedConds[j]! },
        }, ifLoc));
        andRef = andName;
      }

      if (condRefs[i] !== null) {
        // Middle branch: AND with own condition
        const finalName = fresh();
        result.push(withLoc({
          name: finalName,
          value: { kind: 'bin_op', op: '&&', left: andRef, right: condRefs[i]! },
        }, ifLoc));
        effectiveConds.push(finalName);
      } else {
        // Final else: just the AND of negations
        effectiveConds.push(andRef);
      }
    }

    // 2b. C20 — preserve a dropped terminal `assert(false)` else.
    //
    // `collectUpdateBranches` transforms a dispatch chain whose branches each
    // end in a single `update_prop` into this flat conditional-assignment form.
    // When the chain's terminal else is `assert(false)` it returns the branches
    // WITHOUT a catch-all final branch (every branch keeps a non-null condRef),
    // dropping the abort. But that assert(false) is the ONLY thing rejecting a
    // selector value that matches no branch: without it, an unmatched selector
    // leaves every property at its old value — a spendable NO-OP state
    // continuation instead of a failed script (a funds-safety bug).
    //
    // A real final else (`else { prop = ... }`) instead yields a catch-all
    // branch with condRef === null, and needs no guard because every selector
    // value maps to some branch. So the presence of a null-condRef terminal
    // branch exactly distinguishes the two cases.
    //
    // Re-introduce the abort as `assert(cond0 || cond1 || ... || cond_{N-1})`:
    // if no branch condition held, the OR is false and the script aborts —
    // byte-identical to the original `assert(false)` semantics for the
    // unmatched position, and a no-op (`assert(true)`) whenever a branch runs.
    const hasCatchAllElse = branches[branches.length - 1]!.condRef === null;
    if (!hasCatchAllElse) {
      // Every branch here has a non-null condRef (only a catch-all final else
      // is null, and there is none), so the OR fully covers the selector space.
      let orRef = condRefs[0]!;
      for (let i = 1; i < condRefs.length; i++) {
        const orName = fresh();
        result.push(withLoc({
          name: orName,
          value: { kind: 'bin_op', op: '||', left: orRef, right: condRefs[i]! },
        }, ifLoc));
        orRef = orName;
      }
      result.push(withLoc({
        name: fresh(),
        value: { kind: 'assert', value: orRef },
      }, ifLoc));
    }

    // 3. For each branch, emit: load_old, conditional if-expression, update_prop
    for (let i = 0; i < branches.length; i++) {
      const branch = branches[i]!;
      const branchLoc = branch.updateLoc ?? ifLoc;

      // Load old property value
      const oldPropRef = fresh();
      result.push(withLoc({
        name: oldPropRef,
        value: { kind: 'load_prop', name: branch.propName },
      }, branchLoc));

      // Remap value bindings for the then-branch
      const branchMap: Record<string, string> = { ...nameMap };
      const thenBindings: ANFBinding[] = [];
      for (const vb of branch.valueBindings) {
        const newName = fresh();
        branchMap[vb.name] = newName;
        thenBindings.push(withLoc({
          name: newName,
          value: remapValueRefs(vb.value, branchMap),
        }, vb.sourceLoc ?? branchLoc));
      }

      // An arm's VALUE is its LAST binding. `valueBindings` is everything
      // before the original `update_prop`, which ends on the assigned value
      // only when that value was computed INSIDE the arm. When the arm assigns
      // something bound outside it — a local, or anything hoisted before the
      // chain — `valueBindings` does not contain it and is usually empty, so
      // the arm was emitted EMPTY and stack lowering padded it with a zero
      // push: `if (p == 0n) { this.c0 = someLocal; }` compiled to
      // `this.c0 = 0`, silently corrupting state on the MATCHED branch.
      // (TicTacToe's `this.cN = this.turn` escapes only because its
      // `load_prop` lands inside the arm.)
      //
      // Materialise the value explicitly whenever the arm does not already end
      // on it. When it does — every shape that compiled correctly before —
      // this is a no-op and no bytes move.
      const mappedValueRef = branchMap[branch.valueRef] ?? branch.valueRef;
      const thenLast = thenBindings[thenBindings.length - 1];
      if (!thenLast || thenLast.name !== mappedValueRef) {
        thenBindings.push(withLoc({
          name: fresh(),
          value: { kind: 'load_const', value: `@ref:${mappedValueRef}` },
        }, branchLoc));
      }

      // Else branch: keep old property value
      const keepName = fresh();
      const elseBindings: ANFBinding[] = [
        withLoc({ name: keepName, value: { kind: 'load_const', value: `@ref:${oldPropRef}` } }, branchLoc),
      ];

      // Emit conditional if-expression
      const condIfRef = fresh();
      result.push(withLoc({
        name: condIfRef,
        value: {
          kind: 'if',
          cond: effectiveConds[i]!,
          then: thenBindings,
          else: elseBindings,
        },
      }, branchLoc));

      // Emit update_prop
      result.push(withLoc({
        name: fresh(),
        value: { kind: 'update_prop', name: branch.propName, value: condIfRef },
      }, branchLoc));
    }
  }

  return result;
}
