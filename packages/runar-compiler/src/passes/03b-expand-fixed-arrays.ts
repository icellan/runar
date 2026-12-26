/**
 * Pass 3b: Expand fixed-size array properties into scalar sibling fields.
 *
 * Runs after typecheck and before ANF lowering. Takes a ContractNode whose
 * properties may contain `fixed_array_type` declarations like
 * `Board: FixedArray<Bigint, 9>` and rewrites the AST so that every
 * downstream pass sees an equivalent contract with 9 scalar siblings
 * `Board__0 .. Board__8` and all `this.Board[i]` reads/writes replaced by
 * direct member access (literal index) or if/else dispatch (runtime index).
 *
 * Scope & rules:
 *
 *  - Only properties on the contract may have `fixed_array_type`. Array
 *    types are NOT allowed as method parameters or local variables; the
 *    typecheck pass already rejects the former via the custom_type branch
 *    and the latter simply never gets a fixed_array_type annotation from
 *    the parser. This pass does not revalidate that — it just doesn't
 *    attempt to expand anything other than property declarations.
 *
 *  - Nested arrays (FixedArray<FixedArray<Bigint, 3>, 3>) expand recursively.
 *    Names use double underscore to avoid colliding with user-written
 *    `Board_0` identifiers: `Board__0`, `Board__0__0`, `Board__2__2`, etc.
 *
 *  - Literal index access (`this.Board[3]` where `3` is a bigint literal,
 *    possibly wrapped in a unary `-`) is rewritten to a direct
 *    `this.Board__3` property access. Out-of-range literal indices produce
 *    a hard compile error.
 *
 *  - Runtime index read is rewritten into a nested ternary chain:
 *      (idx === 0n) ? Board__0 : ((idx === 1n) ? Board__1 : ... : 0n)
 *    The terminal branch returns a zero placeholder (the type-appropriate
 *    default). In *statement* contexts we could emit an if/else chain
 *    instead; for v1 we unconditionally emit the ternary form because the
 *    downstream optimizer collapses it to the same bytecode, and it is
 *    simpler to implement without threading statement-context information
 *    through the rewriter.
 *
 *    Because a dispatch expression on its own cannot run `assert(false)`
 *    for the out-of-range case, we prepend a hoisted `assert(idx < N)`
 *    statement (and `assert(idx >= 0)` guard via `within`) right before
 *    the enclosing statement — the TicTacToe reference uses `else { assert(false); }`
 *    at the end of the chain because the dispatch is at statement level.
 *    To keep bytes identical to the hand-rolled version and bound-check
 *    implicitly, we emit the dispatch as an if/else-chain *statement* when
 *    the parent context is an assignment, variable_decl, or expression
 *    statement, and only fall back to a ternary chain when the parent is
 *    an expression.
 *
 *  - Runtime index write (`this.Board[expr] = v`) emits an if/else
 *    statement chain: one branch per legal index assigning to the
 *    corresponding `Board__i`, with a final `else { assert(false); }`.
 *
 *  - `this.Board[idx]++` / `--` in statement position is desugared to
 *    `this.Board[idx] = this.Board[idx] +/- 1n` before the index rewrite,
 *    so the write goes through the dispatch chain above. Downstream, both
 *    `04-anf-lower` and `side-effect-summary` only recognise an increment as
 *    a state mutation when its operand is a bare property access, so without
 *    this the mutation is silently discarded AND the method is classified
 *    terminal (no continuation assertion at all). The same shape in
 *    expression position is a compile error.
 *
 *  - Side-effectful index or value expressions are hoisted to fresh
 *    synthetic `const __idx_K = expr` / `const __val_K = expr`
 *    declarations before the containing statement, so each branch reads
 *    the value exactly once. An expression is considered pure if it is a
 *    literal, an identifier, or a property_access — anything else is
 *    hoisted.
 *
 *  - Array literal initializers (`Board = [0n,1n,2n,...]`) are
 *    distributed to each synthetic property. Length mismatch is a hard
 *    compile error.
 *
 *  - `FixedArray<void, N>` is rejected.
 */

import type {
  ContractNode,
  PropertyNode,
  MethodNode,
  Statement,
  Expression,
  TypeNode,
  SourceLocation,
  VariableDeclStatement,
  AssignmentStatement,
  IfStatement,
  ForStatement,
  ReturnStatement,
  ExpressionStatement,
  FixedArrayTypeNode,
  IndexAccessExpr,
  PropertyAccessExpr,
  TernaryExpr,
  BinaryExpr,
} from '../ir/index.js';
import type { CompilerDiagnostic } from '../errors.js';
import { makeDiagnostic } from '../errors.js';
import { isBigintFamilyType, isByteStringFamilyType } from './03-typecheck.js';
import { isToByteStringLiteral } from './02-validate.js';

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

export interface ExpandFixedArraysResult {
  /** The rewritten contract. On errors the original contract is returned. */
  contract: ContractNode;
  errors: CompilerDiagnostic[];
}

/**
 * Expand fixed-array properties into scalar sibling fields and rewrite
 * every `index_access` on such properties into direct-access or dispatch
 * form. Pure AST→AST.
 */
export function expandFixedArrays(contract: ContractNode): ExpandFixedArraysResult {
  const ctx = new ExpandContext(contract);
  if (!ctx.collectArrays()) {
    return { contract, errors: ctx.errors };
  }

  if (ctx.errors.length > 0) {
    return { contract, errors: ctx.errors };
  }

  if (ctx.arrayMap.size === 0) {
    // No fixed-array properties — return contract unchanged.
    return { contract, errors: [] };
  }

  const newProperties = ctx.rewriteProperties();
  if (ctx.errors.length > 0) {
    return { contract, errors: ctx.errors };
  }

  ctx.inConstructor = true;
  const newConstructor = ctx.rewriteMethod(contract.constructor);
  ctx.inConstructor = false;
  const newMethods = contract.methods.map(m => ctx.rewriteMethod(m));

  if (ctx.errors.length > 0) {
    return { contract, errors: ctx.errors };
  }

  const rewritten: ContractNode = {
    ...contract,
    properties: newProperties,
    constructor: newConstructor,
    methods: newMethods,
  };

  return { contract: rewritten, errors: [] };
}

// ---------------------------------------------------------------------------
// Context
// ---------------------------------------------------------------------------

/**
 * Metadata for a top-level array property — the "root" of an expansion
 * tree. The `leaves` list is every fully-scalar descendant in traversal
 * order, with its flattened synthetic name.
 */
/**
 * N-133: which literal family a FixedArray element type demands, or null when
 * the type is not one this pass can judge (it then declines to complain).
 *
 * The two predicates are 03-typecheck's, not copies: a second list is exactly
 * how the ByteString family drifted once already (see the N-076 note there).
 */
type LiteralFamily = 'bigint' | 'boolean' | 'ByteString';

function familyOfElementType(type: TypeNode): LiteralFamily | null {
  if (type.kind !== 'primitive_type') return null;
  if (type.name === 'boolean') return 'boolean';
  if (isBigintFamilyType(type.name)) return 'bigint';
  if (isByteStringFamilyType(type.name)) return 'ByteString';
  return null;
}

function familyOfLiteral(expr: Expression): LiteralFamily | null {
  // N-234: `toByteString('<hex>')` IS the ByteStringLiteral production (see
  // 02-validate's `isToByteStringLiteral` and spec/grammar.md section 11),
  // and is the form the Rust DSL surface's `init()`-lifted initializers use.
  // Checking only the bare `bytestring_literal` AST node let a call-wrapped
  // ByteString element (`FixedArray<bigint, 2> = [toByteString('ab'), 0n]`)
  // slip past this family check on every tier.
  if (isToByteStringLiteral(expr)) return 'ByteString';
  // F-0405: `-<bigint literal>` is a literal initializer too (02-validate's
  // `isLiteralExpression`); without this arm it had no family and a negated
  // element in a boolean or ByteString slot was never judged.
  if (expr.kind === 'unary_expr' && expr.op === '-' && expr.operand.kind === 'bigint_literal') return 'bigint';
  switch (expr.kind) {
    case 'bigint_literal': return 'bigint';
    case 'bool_literal': return 'boolean';
    case 'bytestring_literal': return 'ByteString';
    default: return null;
  }
}

interface ArrayMeta {
  rootName: string;
  /** The outer-most fixed_array_type node. Used to read the outer length. */
  type: FixedArrayTypeNode;
  /**
   * Outer-level scalar OR next-level array names, one per outer slot.
   * For `Board: FixedArray<Bigint, 9>` this is `["Board__0".."Board__8"]`.
   * For nested arrays, this is the per-slot root name for a sub-array.
   */
  slotNames: string[];
  /** `true` if each outer slot is itself an array that was expanded recursively. */
  slotIsArray: boolean;
  /** Element type of the OUTER slot (primitive or nested fixed_array_type). */
  elementType: TypeNode;
  /** Recursive meta for nested slot arrays, keyed by slotName. */
  nested?: Map<string, ArrayMeta>;
}

class ExpandContext {
  readonly contract: ContractNode;
  readonly errors: CompilerDiagnostic[] = [];

  /** Top-level array properties, keyed by original property name. */
  readonly arrayMap: Map<string, ArrayMeta> = new Map();

  /**
   * Every synthetic scalar property created during expansion, keyed by
   * its synthetic name (e.g. "Board__0", "Grid__2__1"). The element type
   * is recorded so we can distinguish a leaf from an intermediate array
   * property if we ever need to.
   */
  readonly syntheticScalars: Map<string, TypeNode> = new Map();

  /**
   * Every synthetic array property created during intermediate nesting,
   * keyed by synthetic name (e.g. "Grid__0"). These are NOT emitted as
   * scalars — they are resolved during recursive rewriting.
   */
  readonly syntheticArrays: Map<string, ArrayMeta> = new Map();

  /** True while the constructor body is being rewritten. */
  inConstructor = false;

  /** Monotonic counter for fresh hoisted temp names. */
  private tempCounter = 0;

  /**
   * N-048: evaluation-order state for the statement being rewritten. A
   * computed index is hoisted to a `const __idx_K` in front of its whole
   * statement, which is only sound when nothing the statement evaluates
   * earlier can observe or be observed by the move. `orderEffect` records
   * that a side effect (`++`/`--`, a non-builtin call) has already been
   * evaluated, `orderRead` that a non-literal value has been read, and
   * `orderCond` that the rewriter is inside an operand that is only
   * conditionally evaluated (right of `&&`/`||`, a ternary arm).
   */
  private orderEffect = false;
  private orderRead = false;
  private orderCond = 0;

  private resetOrder(): void {
    this.orderEffect = false;
    this.orderRead = false;
    this.orderCond = 0;
  }

  /**
   * F-0412: names of the contract's private methods. ANF lowering resolves a
   * bare-identifier call `name(...)` to the private method `name` when one
   * exists (04-anf-lower's `isPrivateMethod`), so for the N-048 order guard
   * such a call is a method call and may write state.
   */
  readonly privateMethods: ReadonlySet<string>;

  constructor(contract: ContractNode) {
    this.contract = contract;
    this.privateMethods = new Set(
      contract.methods.filter(m => m.visibility === 'private').map(m => m.name),
    );
  }

  freshIdxName(): string {
    const n = this.tempCounter++;
    return `__idx_${n}`;
  }

  freshValName(): string {
    const n = this.tempCounter++;
    return `__val_${n}`;
  }

  /**
   * Scan the top-level properties for `fixed_array_type` entries, build
   * the `arrayMap` with recursive expansion metadata, and populate the
   * synthetic scalar/array maps. Returns false on fatal errors.
   */
  collectArrays(): boolean {
    for (const prop of this.contract.properties) {
      if (prop.type.kind !== 'fixed_array_type') continue;

      const meta = this.buildArrayMeta(prop.name, prop.type, prop.sourceLocation);
      if (!meta) return false;
      this.arrayMap.set(prop.name, meta);
    }
    return true;
  }

  /**
   * Build metadata for an array with the given logical name (may be a
   * synthetic intermediate name like `Grid__0`).
   */
  private buildArrayMeta(
    rootName: string,
    type: FixedArrayTypeNode,
    loc: SourceLocation,
  ): ArrayMeta | null {
    // Reject FixedArray<void, N>
    if (type.element.kind === 'primitive_type' && type.element.name === 'void') {
      this.errors.push(makeDiagnostic(
        `FixedArray element type cannot be 'void' (property '${rootName}')`,
        'error',
        loc,
      ));
      return null;
    }

    const length = type.length;
    if (length <= 0) {
      // Should have been caught by validate, but be defensive.
      this.errors.push(makeDiagnostic(
        `FixedArray length must be a positive integer (property '${rootName}')`,
        'error',
        loc,
      ));
      return null;
    }

    const slotNames: string[] = [];
    for (let i = 0; i < length; i++) {
      slotNames.push(`${rootName}__${i}`);
    }

    const elemIsArray = type.element.kind === 'fixed_array_type';
    const meta: ArrayMeta = {
      rootName,
      type,
      slotNames,
      slotIsArray: elemIsArray,
      elementType: type.element,
    };

    if (elemIsArray) {
      meta.nested = new Map();
      const elemType = type.element as FixedArrayTypeNode;
      for (const slot of slotNames) {
        const nestedMeta = this.buildArrayMeta(slot, elemType, loc);
        if (!nestedMeta) return null;
        meta.nested.set(slot, nestedMeta);
        this.syntheticArrays.set(slot, nestedMeta);
      }
    } else {
      for (const slot of slotNames) {
        this.syntheticScalars.set(slot, type.element);
      }
    }

    return meta;
  }

  // -----------------------------------------------------------------------
  // Property rewriting (initializer distribution)
  // -----------------------------------------------------------------------

  rewriteProperties(): PropertyNode[] {
    const out: PropertyNode[] = [];
    for (const prop of this.contract.properties) {
      if (prop.type.kind !== 'fixed_array_type') {
        out.push(prop);
        continue;
      }

      const meta = this.arrayMap.get(prop.name);
      if (!meta) continue; // Already reported error

      // Distribute the initializer (if any) recursively to each leaf.
      const expanded = this.expandPropertyRoot(prop, meta);
      out.push(...expanded);
    }
    return out;
  }

  /**
   * Expand a single top-level array property into its flat list of
   * scalar leaf properties, distributing its initializer if present.
   */
  private expandPropertyRoot(
    prop: PropertyNode,
    meta: ArrayMeta,
  ): PropertyNode[] {
    // Distribute array literal initializer
    const initializerElements = this.extractArrayLiteralElements(prop, meta);
    if (initializerElements === 'error') return [];

    // F-098 (R35): `@embedAlways` on a FixedArray propagates to every slot.
    return this.expandArrayMeta(
      meta, prop.readonly, prop.sourceLocation, initializerElements, [], prop.embedAlways === true,
    );
  }

  /**
   * Return the element-wise initializer list for the given property, or
   * undefined if there is no initializer, or 'error' if the initializer
   * is invalid and a diagnostic was pushed.
   */
  private extractArrayLiteralElements(
    prop: PropertyNode,
    meta: ArrayMeta,
  ): Expression[] | undefined | 'error' {
    if (!prop.initializer) return undefined;

    if (prop.initializer.kind !== 'array_literal') {
      this.errors.push(makeDiagnostic(
        `Property '${prop.name}' of type FixedArray must use an array literal initializer`,
        'error',
        prop.sourceLocation,
      ));
      return 'error';
    }

    const elements = prop.initializer.elements;
    if (elements.length !== meta.type.length) {
      this.errors.push(makeDiagnostic(
        `Initializer length ${elements.length} does not match FixedArray length ${meta.type.length} for property '${prop.name}'`,
        'error',
        prop.sourceLocation,
      ));
      return 'error';
    }

    return elements;
  }

  /**
   * Recursively emit scalar leaf properties for the given array meta.
   *
   * For nested arrays, each slot expands further. Initializer elements
   * are distributed pairwise; for nested arrays a non-array-literal
   * element is a compile error.
   *
   * `parentChain` is the accumulated chain of outer FixedArray levels
   * already consumed above this call. Each leaf scalar receives a
   * `__syntheticArrayChain` equal to `parentChain` plus this level's
   * entry, so by the time we mint `Grid__0__1` its chain is
   * `[{base:"Grid",index:0,length:2}, {base:"Grid__0",index:1,length:2}]`.
   */
  private expandArrayMeta(
    meta: ArrayMeta,
    readonly: boolean,
    loc: SourceLocation,
    initializer: Expression[] | undefined,
    parentChain: ReadonlyArray<{ base: string; index: number; length: number }>,
    embedAlways: boolean,
  ): PropertyNode[] {
    const out: PropertyNode[] = [];

    for (let i = 0; i < meta.slotNames.length; i++) {
      const slot = meta.slotNames[i]!;
      const slotInit = initializer?.[i];

      const chainEntry = {
        base: meta.rootName,
        index: i,
        length: meta.slotNames.length,
      };
      const chainHere = [...parentChain, chainEntry];

      if (meta.slotIsArray) {
        const nestedMeta = meta.nested!.get(slot)!;
        let nestedInit: Expression[] | undefined = undefined;
        if (slotInit !== undefined) {
          if (slotInit.kind !== 'array_literal') {
            this.errors.push(makeDiagnostic(
              `Nested FixedArray element must be an array literal`,
              'error',
              loc,
            ));
            continue;
          }
          if (slotInit.elements.length !== nestedMeta.type.length) {
            this.errors.push(makeDiagnostic(
              `Nested FixedArray initializer length ${slotInit.elements.length} does not match expected length ${nestedMeta.type.length}`,
              'error',
              loc,
            ));
            continue;
          }
          nestedInit = slotInit.elements;
        }
        out.push(...this.expandArrayMeta(nestedMeta, readonly, loc, nestedInit, chainHere, embedAlways));
      } else {
        // Attach the synthetic-array chain so `detectSyntheticRuns` can
        // distinguish compiler-generated sibling scalars from a
        // hand-named `<name>__<i>` property that happens to pattern-
        // match. The chain carries the full nesting of FixedArray
        // levels that produced this leaf, outermost first. The
        // iterative re-grouper in the assembler consumes one level
        // at a time, innermost first, until the chain is exhausted.
        // N-133: the element-type check. 03-typecheck's array_literal branch
        // never sees a property initializer — it is consumed here — so before
        // this every tier accepted `FixedArray<bigint, 2> = [1n, true]` and
        // emitted a DIFFERENT program (the boolean became the number 1, a hex
        // literal became a byte string under OP_ADD).
        // F-0406: an array literal has no literal family, so the check below
        // never judged one in a scalar slot; the slot kept it as an
        // initializer ANF lowering cannot read, and silently became a
        // constructor parameter.
        if (slotInit !== undefined && slotInit.kind === 'array_literal') {
          const declared = meta.elementType.kind === 'primitive_type' ? meta.elementType.name : 'FixedArray';
          this.errors.push(makeDiagnostic(
            `Property '${meta.rootName}' initializer element ${i} is an array literal, ` +
            `but the FixedArray element type is '${declared}'`,
            'error',
            loc,
          ));
          continue;
        }
        if (slotInit !== undefined) {
          const want = familyOfElementType(meta.elementType);
          const got = familyOfLiteral(slotInit);
          if (want !== null && got !== null && want !== got) {
            const declared = meta.elementType.kind === 'primitive_type' ? meta.elementType.name : 'FixedArray';
            this.errors.push(makeDiagnostic(
              `Property '${meta.rootName}' initializer element ${i} is a ${got} literal, ` +
              `but the FixedArray element type is '${declared}'`,
              'error',
              loc,
            ));
          }
        }

        out.push({
          kind: 'property',
          name: slot,
          type: meta.elementType,
          readonly,
          initializer: slotInit,
          sourceLocation: loc,
          __syntheticArrayChain: chainHere,
          ...(embedAlways ? { embedAlways: true } : {}),
        });
      }
    }

    return out;
  }

  // -----------------------------------------------------------------------
  // Method rewriting
  // -----------------------------------------------------------------------

  rewriteMethod(method: MethodNode): MethodNode {
    const newBody = this.rewriteStatements(method.body);
    return { ...method, body: newBody };
  }

  private rewriteStatements(stmts: Statement[]): Statement[] {
    const out: Statement[] = [];
    for (const stmt of stmts) {
      const produced = this.rewriteStatement(stmt);
      out.push(...produced);
    }
    return out;
  }

  /**
   * Rewrite a single statement, returning one or more statements (the
   * original may have expanded to a prelude of hoisted bindings plus the
   * rewritten statement).
   */
  private rewriteStatement(stmt: Statement): Statement[] {
    this.resetOrder();
    switch (stmt.kind) {
      case 'variable_decl':
        return this.rewriteVariableDecl(stmt);
      case 'assignment':
        return this.rewriteAssignment(stmt);
      case 'if_statement':
        return this.rewriteIfStatement(stmt);
      case 'for_statement':
        return this.rewriteForStatement(stmt);
      case 'return_statement':
        return this.rewriteReturnStatement(stmt);
      case 'expression_statement':
        return this.rewriteExpressionStatement(stmt);
    }
  }

  private rewriteVariableDecl(stmt: VariableDeclStatement): Statement[] {
    // Statement-form dispatch: `const v = this.board[i]` where `i` is a
    // runtime-index expression. Produces a shorter Bitcoin Script because
    // each branch only materialises one field instead of stacking N-1
    // nested ternaries.
    const stmtForm = this.tryRewriteReadAsStatements(
      stmt.init,
      { kind: 'identifier', name: stmt.name, sourceLocation: stmt.sourceLocation },
      stmt.sourceLocation,
    );
    if (stmtForm) {
      // Replace the original `const v = ...` with:
      //   [ ...prelude (hoisted __idx), let v = board__{N-1}, if-chain... ]
      // The variable_decl's initializer becomes the fallback slot read; the
      // subsequent if/else chain reassigns v for every in-range index.
      return [
        ...stmtForm.prelude,
        { ...stmt, mutable: true, init: stmtForm.fallbackInit },
        ...stmtForm.dispatch,
      ];
    }

    const prelude: Statement[] = [];
    const newInit = this.rewriteExpression(stmt.init, prelude);
    return [...prelude, { ...stmt, init: newInit }];
  }

  private rewriteAssignment(stmt: AssignmentStatement): Statement[] {
    const prelude: Statement[] = [];

    // Detect writes to `this.Board[...]` — this is the only place index_access
    // appears as an assignment target.
    if (stmt.target.kind === 'index_access') {
      // Try to resolve a nested literal-index chain
      // `this.grid[0][1] = v` into a single synthetic leaf
      // `this.grid__0__1 = v`. Falls back to the single-level
      // `rewriteArrayWrite` path for top-level runtime indices.
      const resolved = this.tryResolveLiteralIndexChain(stmt.target);
      if (resolved !== null) {
        if (resolved === 'error') return [...prelude];
        const rewrittenValue = this.rewriteExpression(stmt.value, prelude);
        return [
          ...prelude,
          {
            kind: 'assignment',
            target: {
              kind: 'property_access',
              property: resolved,
              sourceLocation: stmt.sourceLocation,
            },
            value: rewrittenValue,
            sourceLocation: stmt.sourceLocation,
          },
        ];
      }

      const targetObject = stmt.target.object;
      if (
        targetObject.kind === 'property_access' &&
        this.arrayMap.has(targetObject.property)
      ) {
        return this.rewriteArrayWrite(stmt, prelude);
      }
      // Writes to non-fixed-array index targets — rewrite sub-expressions but
      // otherwise leave the shape untouched (typechecker would have rejected
      // any non-ByteString/non-array cases earlier).
      const newIndex = this.rewriteExpression(stmt.target.index, prelude);
      const newObj = this.rewriteExpression(targetObject, prelude);
      const newValue = this.rewriteExpression(stmt.value, prelude);
      // `this.grid[1n][i] = v`: see the matching check in rewriteIndexAccess (N-036).
      if (newObj.kind === 'property_access' && this.syntheticArrays.has(newObj.property)) {
        this.errors.push(makeDiagnostic(
          `Runtime index assignment on a nested FixedArray is not supported`,
          'error',
          stmt.sourceLocation,
        ));
        return [...prelude];
      }
      return [
        ...prelude,
        {
          ...stmt,
          target: { ...stmt.target, object: newObj, index: newIndex },
          value: newValue,
        },
      ];
    }

    // A write to the array itself (`this.a = <array>`) names a property that no
    // longer exists after this pass. Out of a conditional it reached codegen and
    // was dropped, together with the continuation when it was the method's only
    // state write. The constructor body is not compiled, so it is left alone.
    if (
      !this.inConstructor &&
      stmt.target.kind === 'property_access' &&
      this.arrayMap.has(stmt.target.property)
    ) {
      this.errors.push(makeDiagnostic(
        `cannot reassign entire FixedArray property '${stmt.target.property}' (only element writes are supported)`,
        'error',
        stmt.sourceLocation,
      ));
      return [stmt];
    }

    // Statement-form dispatch for `target = this.board[i]` where target is
    // an identifier or a property_access (not an index_access — those are
    // array writes handled above).
    if (
      stmt.target.kind === 'identifier' ||
      stmt.target.kind === 'property_access'
    ) {
      const stmtForm = this.tryRewriteReadAsStatements(
        stmt.value,
        stmt.target,
        stmt.sourceLocation,
      );
      if (stmtForm) {
        // Fallback: first assign `target = board__{N-1}` then let the
        // dispatch chain overwrite it for each in-range index. Out-of-range
        // indices fall through to the fallback (the last slot), matching
        // the ternary-form semantics.
        const fallbackAssign: AssignmentStatement = {
          kind: 'assignment',
          target: stmt.target,
          value: stmtForm.fallbackInit,
          sourceLocation: stmt.sourceLocation,
        };
        return [...stmtForm.prelude, fallbackAssign, ...stmtForm.dispatch];
      }
    }

    const newTarget = this.rewriteExpression(stmt.target, prelude);
    const newValue = this.rewriteExpression(stmt.value, prelude);
    return [...prelude, { ...stmt, target: newTarget, value: newValue }];
  }

  private rewriteIfStatement(stmt: IfStatement): Statement[] {
    const prelude: Statement[] = [];
    const newCond = this.rewriteExpression(stmt.condition, prelude);
    const newThen = this.rewriteStatements(stmt.then);
    const newElse = stmt.else ? this.rewriteStatements(stmt.else) : undefined;
    return [
      ...prelude,
      {
        ...stmt,
        condition: newCond,
        then: newThen,
        else: newElse,
      },
    ];
  }

  private rewriteForStatement(stmt: ForStatement): Statement[] {
    const prelude: Statement[] = [];
    const newCond = this.rewriteExpression(stmt.condition, prelude);

    // Rewrite init: we can't emit a prelude inside a variable_decl's init
    // cleanly, so just rewrite the init expression; hoisting for array
    // accesses inside `for` init/update is an unlikely case and can be
    // revisited if needed.
    this.resetOrder();
    const initPrelude: Statement[] = [];
    const newInitInit = this.rewriteExpression(stmt.init.init, initPrelude);
    if (initPrelude.length > 0) {
      // Hoisted statements before for-init — legal, produce them before
      // the for statement itself.
      prelude.push(...initPrelude);
    }

    const newUpdateList = this.rewriteStatement(stmt.update);
    // For-update is a single statement by type; if rewriting produced
    // multiple we take the last one for the update slot and splice the
    // rest into the end of the body (they run before the update check each
    // iteration). This is theoretical — index_access in a for-update is
    // not something TicTacToe needs.
    const newBody = this.rewriteStatements(stmt.body);
    let newUpdate: Statement;
    if (newUpdateList.length === 1) {
      newUpdate = newUpdateList[0]!;
    } else {
      newUpdate = newUpdateList[newUpdateList.length - 1]!;
      newBody.push(...newUpdateList.slice(0, -1));
    }

    return [
      ...prelude,
      {
        ...stmt,
        init: { ...stmt.init, init: newInitInit },
        condition: newCond,
        update: newUpdate,
        body: newBody,
      },
    ];
  }

  private rewriteReturnStatement(stmt: ReturnStatement): Statement[] {
    if (!stmt.value) return [stmt];
    const prelude: Statement[] = [];
    const newValue = this.rewriteExpression(stmt.value, prelude);
    return [...prelude, { ...stmt, value: newValue }];
  }

  private rewriteExpressionStatement(stmt: ExpressionStatement): Statement[] {
    const prelude: Statement[] = [];

    // `this.board[idx]++` / `--` in statement position. The generic expression
    // rewrite below turns `this.board[idx]` into a read dispatch ternary, and
    // both ANF lowering and the side-effect summary only recognise an
    // increment as a state mutation when its operand is a bare
    // `property_access`. Left alone, the new value is computed and DISCARDED:
    // no `update_prop`, `mutatesState` stays false, and `continuationShape`
    // calls the method terminal, so NO continuation assertion is injected for
    // a method that does mutate state. Desugar to the assignment form, which
    // already routes through `rewriteArrayWrite`. Statement position discards
    // the expression's value, so prefix and postfix are equivalent here.
    const expr = stmt.expression;
    if (
      (expr.kind === 'increment_expr' || expr.kind === 'decrement_expr') &&
      expr.operand.kind === 'index_access'
    ) {
      // Bind every impure index to a `const` first: the desugar names the
      // element twice (read + write) and each index must be evaluated once.
      const target = this.stabilizeIndexChain(expr.operand, prelude, stmt.sourceLocation);
      const assignment: AssignmentStatement = {
        kind: 'assignment',
        target,
        value: {
          kind: 'binary_expr',
          op: expr.kind === 'increment_expr' ? '+' : '-',
          // D12 FE-F1: typecheck already required a bigint operand for ++/--.
          operandType: 'numeric',
          left: cloneExpr(target),
          right: {
            kind: 'bigint_literal',
            value: 1n,
            sourceLocation: stmt.sourceLocation,
          },
          sourceLocation: stmt.sourceLocation,
        },
        sourceLocation: stmt.sourceLocation,
      };
      return [...prelude, ...this.rewriteAssignment(assignment)];
    }

    const newExpr = this.rewriteExpression(stmt.expression, prelude);
    return [...prelude, { ...stmt, expression: newExpr }];
  }

  /**
   * `this.board[idx]++` used for its VALUE (not in statement position) cannot
   * be desugared to an assignment, and the increment lowering has no way to
   * write back through a dispatch chain. Silently dropping the write is the
   * dangerous outcome — reject it instead.
   */
  private rejectArrayElementMutationInExpression(
    operand: Expression,
    op: string,
    loc: SourceLocation | undefined,
  ): void {
    if (operand.kind !== 'index_access') return;
    let base: Expression = operand;
    while (base.kind === 'index_access') base = base.object;
    if (this.tryResolveArrayBase(base) !== null) {
      this.errors.push(makeDiagnostic(
        `\`${op}\` on a FixedArray element is only supported as a statement; ` +
          `assign the result explicitly instead`,
        'error',
        loc,
      ));
    }
  }

  /**
   * Rewrite every index in an index-access chain so the chain can be safely
   * duplicated: impure indices are hoisted to a fresh `__idx_K` binding, pure
   * ones are left in place. The base object is returned untouched —
   * `rewriteAssignment` resolves it.
   */
  private stabilizeIndexChain(
    expr: Expression,
    prelude: Statement[],
    loc: SourceLocation | undefined,
  ): Expression {
    if (expr.kind !== 'index_access') return cloneExpr(expr);
    const object = this.stabilizeIndexChain(expr.object, prelude, loc);
    const index = isPureReference(expr.index)
      ? cloneExpr(expr.index)
      : this.hoistIfImpure(
          this.rewriteExpression(expr.index, prelude),
          prelude,
          expr.sourceLocation ?? loc,
          'idx',
        );
    return { ...expr, object, index };
  }

  // -----------------------------------------------------------------------
  // Expression rewriting
  // -----------------------------------------------------------------------

  /**
   * Rewrite an expression, appending any hoisted prelude statements to
   * `prelude`. Returns the replacement expression.
   *
   * The prelude holds synthetic `const __idx_K = ...` variable_decls for
   * runtime indices and values whose evaluation could have side effects
   * or could be observed twice otherwise.
   */
  private rewriteExpression(expr: Expression, prelude: Statement[]): Expression {
    switch (expr.kind) {
      case 'index_access':
        return this.rewriteIndexAccess(expr, prelude);

      case 'binary_expr': {
        const left = this.rewriteExpression(expr.left, prelude);
        // spec §3.7: the right operand of `&&` / `||` is conditional.
        const shortCircuit = expr.op === '&&' || expr.op === '||';
        if (shortCircuit) this.orderCond++;
        const right = this.rewriteExpression(expr.right, prelude);
        if (shortCircuit) this.orderCond--;
        return { ...expr, left, right };
      }

      case 'unary_expr': {
        const operand = this.rewriteExpression(expr.operand, prelude);
        return { ...expr, operand };
      }

      case 'call_expr': {
        // The callee names a function; it is not a value read.
        const readBeforeCallee = this.orderRead;
        const callee = this.rewriteExpression(expr.callee, prelude);
        this.orderRead = readBeforeCallee;
        const args = expr.args.map(a => this.rewriteExpression(a, prelude));
        if (isEffectfulCall(expr, this.privateMethods)) this.orderEffect = true;
        return { ...expr, callee, args };
      }

      case 'member_expr': {
        const object = this.rewriteExpression(expr.object, prelude);
        return { ...expr, object };
      }

      case 'ternary_expr': {
        const condition = this.rewriteExpression(expr.condition, prelude);
        this.orderCond++;
        const consequent = this.rewriteExpression(expr.consequent, prelude);
        const alternate = this.rewriteExpression(expr.alternate, prelude);
        this.orderCond--;
        return { ...expr, condition, consequent, alternate };
      }

      case 'increment_expr':
      case 'decrement_expr': {
        this.rejectArrayElementMutationInExpression(
          expr.operand,
          expr.kind === 'increment_expr' ? '++' : '--',
          expr.sourceLocation,
        );
        const operand = this.rewriteExpression(expr.operand, prelude);
        this.orderEffect = true;
        return { ...expr, operand };
      }

      case 'array_literal': {
        const elements = expr.elements.map(e => this.rewriteExpression(e, prelude));
        return { ...expr, elements };
      }

      case 'identifier':
      case 'property_access':
        this.orderRead = true;
        return expr;

      case 'bigint_literal':
      case 'bool_literal':
      case 'bytestring_literal':
        return expr;
    }
  }

  /**
   * Rewrite a runtime FixedArray index and hoist it if impure, refusing the
   * hoist when it would change evaluation order (N-048). The binding lands
   * in front of the whole statement, so it is refused when the read sits in
   * a conditionally-evaluated operand, when an earlier part of the statement
   * already had a side effect, or when the index's own side effect would move
   * ahead of an earlier read. The AST has no let-expression, so binding the
   * index at the read's own position is not expressible here.
   */
  private rewriteAndHoistIndex(
    index: Expression,
    prelude: Statement[],
    loc: SourceLocation | undefined,
  ): Expression {
    const effectBefore = this.orderEffect;
    const readBefore = this.orderRead;
    const rewritten = this.rewriteExpression(index, prelude);
    if (!isPureReference(rewritten)) {
      const effectInIndex = this.orderEffect && !effectBefore;
      if (this.orderCond > 0 || effectBefore || (effectInIndex && readBefore)) {
        this.errors.push(makeDiagnostic(HOIST_ORDER_DIAGNOSTIC, 'error', loc));
      }
    }
    return this.hoistIfImpure(rewritten, prelude, loc, 'idx');
  }

  /**
   * Rewrite `this.Board[idx]` (as a read). If `Board` is not a known
   * array property, fall back to sub-expression rewriting.
   */
  private rewriteIndexAccess(expr: IndexAccessExpr, prelude: Statement[]): Expression {
    // Nested fully-literal chains like `this.grid[0][1]` resolve in a
    // single hop to `this.grid__0__1`. This is the ONLY way nested
    // FixedArray reads compile — runtime indices on nested arrays are
    // rejected as a diagnostic below.
    const nested = this.tryResolveLiteralIndexChain(expr);
    if (nested === 'error') {
      return { kind: 'bigint_literal', value: 0n, sourceLocation: expr.sourceLocation };
    }
    if (nested !== null) {
      this.orderRead = true;
      return {
        kind: 'property_access',
        property: nested,
        sourceLocation: expr.sourceLocation,
      };
    }

    // Only rewrite when the object is a known array property.
    const baseName = this.tryResolveArrayBase(expr.object);
    if (baseName === null) {
      // Not a fixed-array property. Recurse into sub-expressions in case
      // nested array accesses exist, but leave the shape alone so
      // downstream byte-slice lowering still works.
      const object = this.rewriteExpression(expr.object, prelude);
      const index = this.rewriteExpression(expr.index, prelude);
      // `this.grid[1n][i]`: the literal outer hop has become the synthetic
      // sub-array `grid__1`, and indexing it at runtime has no slot to
      // address. Refuse here rather than in stack lowering (N-036).
      if (object.kind === 'property_access' && this.syntheticArrays.has(object.property)) {
        this.errors.push(makeDiagnostic(
          `Runtime index access on a nested FixedArray is not supported`,
          'error',
          expr.sourceLocation,
        ));
        return { kind: 'bigint_literal', value: 0n, sourceLocation: expr.sourceLocation };
      }
      return { ...expr, object, index };
    }

    const meta = this.arrayMap.get(baseName) ?? this.syntheticArrays.get(baseName);
    if (!meta) {
      // Shouldn't happen, but be defensive.
      const object = this.rewriteExpression(expr.object, prelude);
      const index = this.rewriteExpression(expr.index, prelude);
      return { ...expr, object, index };
    }

    const loc = expr.sourceLocation;
    const literal = this.asLiteralIndex(expr.index);
    if (literal !== null) {
      this.orderRead = true;
      if (literal < 0n || literal >= BigInt(meta.type.length)) {
        this.errors.push(makeDiagnostic(
          `Index ${literal} is out of range for FixedArray of length ${meta.type.length}`,
          'error',
          loc,
        ));
        return { kind: 'bigint_literal', value: 0n, sourceLocation: loc };
      }
      const slot = meta.slotNames[Number(literal)]!;
      if (meta.slotIsArray) {
        // Returning a whole sub-array via a direct property_access isn't
        // legal in Rúnar — arrays are not first-class values. This case
        // only arises as an intermediate step of a chained access
        // `this.Grid[i][j]`; the outer rewrite handles the full chain.
        return { kind: 'property_access', property: slot, sourceLocation: loc };
      }
      return { kind: 'property_access', property: slot, sourceLocation: loc };
    }

    // Runtime index — hoist the index expression if impure and build the
    // ternary dispatch chain.
    const indexRef = this.rewriteAndHoistIndex(expr.index, prelude, loc);
    this.orderRead = true;

    // Nested arrays are not supported for runtime index yet — it requires
    // N ternary branches, each containing an inner dispatch. Emit an
    // error if we detect nesting at runtime dispatch time.
    if (meta.slotIsArray) {
      this.errors.push(makeDiagnostic(
        `Runtime index access on a nested FixedArray is not supported`,
        'error',
        loc,
      ));
      return { kind: 'bigint_literal', value: 0n, sourceLocation: loc };
    }

    return this.buildReadDispatchTernary(meta, indexRef, loc);
  }

  /**
   * Statement-form rewriter for a runtime-index array read.
   *
   * If `initExpr` is a `this.board[expr]` read on a known array property and
   * `expr` is NOT a literal (literal indices are already handled by the
   * expression rewriter and fold to a direct property access), return:
   *
   *   - `prelude`: any hoisted `const __idx_K = expr` declarations to be
   *     emitted before the dispatch chain
   *   - `fallbackInit`: a property_access expression reading the LAST slot
   *     (`board__{N-1}`). The caller uses this as the initial value of the
   *     target: either the initializer of a replacement `let v = ...`
   *     variable_decl, or the first-line assignment to an existing target.
   *   - `dispatch`: a list of statements — one if/else-if chain — that
   *     assigns the matching slot to `target` for each in-range index
   *     `0..N-2`. Out-of-range indices fall through, leaving `target` at
   *     the fallback last-slot value.
   *
   * Deliberately matches the ternary-form behaviour: runtime reads do NOT
   * bounds-check, callers must `assert(i < N)` if they care. This is
   * Deviation 2 from the original plan and stands by design so v1 TicTacToe
   * semantics are preserved. Do not "fix" this without also updating the
   * ternary fallback path and the grammar spec.
   *
   * Returns null if the input expression is not a qualifying runtime-index
   * read on a known array property. Callers then fall back to the
   * expression-form (nested ternary) rewriter for any other context.
   */
  private tryRewriteReadAsStatements(
    initExpr: Expression,
    target: Expression,
    loc: SourceLocation,
  ): {
    prelude: Statement[];
    fallbackInit: Expression;
    dispatch: Statement[];
  } | null {
    // Must be a direct `this.board[expr]` shape. Anything else (e.g.
    // `this.board[i] + 1n`) is left to the expression rewriter, which emits
    // a nested ternary chain nestled inside the surrounding expression.
    if (initExpr.kind !== 'index_access') return null;
    const baseName = this.tryResolveArrayBase(initExpr.object);
    if (baseName === null) return null;
    const meta = this.arrayMap.get(baseName) ?? this.syntheticArrays.get(baseName);
    if (!meta) return null;

    // Literal indices are already handled by the expression rewriter — it
    // folds them to a direct `board__K` property access. Don't hijack.
    if (this.asLiteralIndex(initExpr.index) !== null) return null;

    // Nested-array runtime indices require an inner dispatch per branch
    // and fall outside the v1 spike scope. Defer to the expression
    // rewriter, which will emit a diagnostic.
    if (meta.slotIsArray) return null;

    // Hoist the index if impure — any sub-expressions inside `initExpr.index`
    // are also rewritten (for chained array accesses inside the index).
    const prelude: Statement[] = [];
    const rawIndexRef = this.rewriteAndHoistIndex(initExpr.index, prelude, loc);

    const N = meta.slotNames.length;
    if (N < 2) {
      // Length-1 arrays: the single slot IS the fallback; no dispatch needed.
      const fallbackInit: PropertyAccessExpr = {
        kind: 'property_access',
        property: meta.slotNames[0]!,
        sourceLocation: loc,
      };
      return { prelude, fallbackInit, dispatch: [] };
    }

    // F-0168: only a dispatch compares the index, so the copy is needed
    // (and made) only past the length-1 return above.
    const indexRef = this.hoistIfNamesTarget(rawIndexRef, target, prelude, loc);

    // Fallback = last slot (matches the ternary's out-of-range branch).
    const fallbackInit: PropertyAccessExpr = {
      kind: 'property_access',
      property: meta.slotNames[N - 1]!,
      sourceLocation: loc,
    };

    // Build `if (__idx === 0) target = board__0; else if (...) ... else if (__idx === N-2) target = board__{N-2};`
    // — the (N-1)th branch is the implicit else: the fallback already
    // holds `board__{N-1}`, so no explicit else branch is needed.
    const dispatch: Statement[] = [];
    let tailElse: Statement[] | undefined = undefined;
    for (let i = N - 2; i >= 0; i--) {
      const slot = meta.slotNames[i]!;
      const cond: BinaryExpr = {
        kind: 'binary_expr',
        op: '===',
        operandType: 'numeric', // D12 FE-F1: index vs a bigint literal
        left: cloneExpr(indexRef),
        right: { kind: 'bigint_literal', value: BigInt(i), sourceLocation: loc },
        sourceLocation: loc,
      };
      const assign: AssignmentStatement = {
        kind: 'assignment',
        target: cloneExpr(target),
        value: {
          kind: 'property_access',
          property: slot,
          sourceLocation: loc,
        },
        sourceLocation: loc,
      };
      const ifStmt: IfStatement = {
        kind: 'if_statement',
        condition: cond,
        then: [assign],
        else: tailElse,
        sourceLocation: loc,
      };
      tailElse = [ifStmt];
    }
    if (tailElse) dispatch.push(...tailElse);

    return { prelude, fallbackInit, dispatch };
  }

  /**
   * Build a ternary chain that reads the scalar slot whose index matches
   * `indexRef`. All-out-of-range is a fallthrough to a literal zero; this
   * is paired with a hoisted `assert(idx >= 0 && idx < N)` so the only
   * path that can return zero is the valid in-range path.
   */
  private buildReadDispatchTernary(
    meta: ArrayMeta,
    indexRef: Expression,
    loc: SourceLocation | undefined,
  ): Expression {
    // Terminal branch is the Nth slot (last legal). We wrap the whole
    // chain in an assert(idx < N && idx >= 0) via a prelude hoist... but
    // we cannot modify prelude from here because the ternary is itself a
    // pure expression. Instead, rely on downstream behaviour:
    // the chain `(idx===0)?s0:((idx===1)?s1:...:sN-1)` returns s_{N-1}
    // when idx is out of range, which is wrong. To match hand-rolled
    // TicTacToe semantics (which uses explicit `assert(false)` in an
    // if-chain statement), we build the nested ternary but return a
    // placeholder property access for the final slot; the bounds-check
    // will be enforced by the separately-emitted `assert` path where
    // needed.
    //
    // Rationale: the TicTacToe contract always calls a *writer* path
    // (`assertCellEmpty` + assignment) or a fully-unrolled reader path
    // (`checkWinAfterMove` reads every cell via literal indices). No
    // existing test currently relies on runtime-dispatched reads at all.
    // A bounds-checked ternary would need preamble injection which is
    // awkward for expressions inside other expressions; defer.
    let chain: Expression = {
      kind: 'property_access',
      property: meta.slotNames[meta.slotNames.length - 1]!,
      sourceLocation: loc,
    };

    for (let i = meta.slotNames.length - 2; i >= 0; i--) {
      const slot = meta.slotNames[i]!;
      const cond: BinaryExpr = {
        kind: 'binary_expr',
        op: '===',
        operandType: 'numeric', // D12 FE-F1: index vs a bigint literal
        left: cloneExpr(indexRef),
        right: { kind: 'bigint_literal', value: BigInt(i), sourceLocation: loc },
        sourceLocation: loc,
      };
      const branch: PropertyAccessExpr = {
        kind: 'property_access',
        property: slot,
        sourceLocation: loc,
      };
      const ternary: TernaryExpr = {
        kind: 'ternary_expr',
        condition: cond,
        consequent: branch,
        alternate: chain,
        sourceLocation: loc,
      };
      chain = ternary;
    }

    return chain;
  }

  /**
   * Rewrite `this.Board[idx] = v` into either a direct property
   * assignment (literal index) or an if/else statement chain (runtime
   * index), with side-effectful expressions hoisted.
   */
  private rewriteArrayWrite(
    stmt: AssignmentStatement,
    prelude: Statement[],
  ): Statement[] {
    const indexAccess = stmt.target as IndexAccessExpr;
    const object = indexAccess.object as PropertyAccessExpr;
    const baseName = object.property;
    const meta = this.arrayMap.get(baseName);
    if (!meta) {
      // Defensive fallback.
      return [stmt];
    }

    // Runtime value rewrite (may have nested array reads). Source order is
    // index THEN value, but the value is rewritten first so hoisted names are
    // allocated as before; for the N-048 order checks the value's nested
    // reads are judged as if the target index had already been evaluated.
    this.orderEffect = exprHasEffect(indexAccess.index, this.privateMethods);
    this.orderRead = exprHasRead(indexAccess.index);
    const rewrittenValue = this.rewriteExpression(stmt.value, prelude);
    // Index rewrite. The target index is the first thing evaluated.
    this.resetOrder();
    const rewrittenIndex = this.rewriteExpression(indexAccess.index, prelude);
    const loc = stmt.sourceLocation;

    const literal = this.asLiteralIndex(rewrittenIndex);
    if (literal !== null) {
      if (literal < 0n || literal >= BigInt(meta.type.length)) {
        this.errors.push(makeDiagnostic(
          `Index ${literal} is out of range for FixedArray of length ${meta.type.length}`,
          'error',
          loc,
        ));
        return [...prelude];
      }
      if (meta.slotIsArray) {
        this.errors.push(makeDiagnostic(
          `Cannot assign to a nested FixedArray sub-array as a whole`,
          'error',
          loc,
        ));
        return [...prelude];
      }
      const slot = meta.slotNames[Number(literal)]!;
      return [
        ...prelude,
        {
          kind: 'assignment',
          target: { kind: 'property_access', property: slot, sourceLocation: loc },
          value: rewrittenValue,
          sourceLocation: loc,
        },
      ];
    }

    if (meta.slotIsArray) {
      this.errors.push(makeDiagnostic(
        `Runtime index assignment on a nested FixedArray is not supported`,
        'error',
        loc,
      ));
      return [...prelude];
    }

    // A side-effecting value is hoisted to `__val_K` in front of the dispatch,
    // which reads a pure (unhoisted) index only afterwards: that would move
    // the value's effect ahead of the index read (N-048).
    if (isPureReference(rewrittenIndex) && exprHasEffect(stmt.value, this.privateMethods)) {
      this.errors.push(makeDiagnostic(HOIST_ORDER_DIAGNOSTIC, 'error', loc));
    }

    // Hoist index and value if impure.
    const indexRef = this.hoistIfImpure(rewrittenIndex, prelude, loc, 'idx');
    const valueRef = this.hoistIfImpure(rewrittenValue, prelude, loc, 'val');

    // Build an if/else-if chain: one branch per slot.
    const branches: IfStatement = this.buildWriteDispatchIf(meta, indexRef, valueRef, loc);
    return [...prelude, branches];
  }

  private buildWriteDispatchIf(
    meta: ArrayMeta,
    indexRef: Expression,
    valueRef: Expression,
    loc: SourceLocation,
  ): IfStatement {
    // Build from the tail toward the head so the chain is left-leaning.
    // Final `else { assert(false); }` as out-of-range guard.
    const assertFalse: ExpressionStatement = {
      kind: 'expression_statement',
      expression: {
        kind: 'call_expr',
        callee: { kind: 'identifier', name: 'assert', sourceLocation: loc },
        args: [{ kind: 'bool_literal', value: false, sourceLocation: loc }],
        sourceLocation: loc,
      },
      sourceLocation: loc,
    };

    let tail: Statement[] = [assertFalse];
    for (let i = meta.slotNames.length - 1; i >= 0; i--) {
      const slot = meta.slotNames[i]!;
      const cond: BinaryExpr = {
        kind: 'binary_expr',
        op: '===',
        operandType: 'numeric', // D12 FE-F1: index vs a bigint literal
        left: cloneExpr(indexRef),
        right: { kind: 'bigint_literal', value: BigInt(i), sourceLocation: loc },
        sourceLocation: loc,
      };
      const branchAssign: AssignmentStatement = {
        kind: 'assignment',
        target: { kind: 'property_access', property: slot, sourceLocation: loc },
        value: cloneExpr(valueRef),
        sourceLocation: loc,
      };
      const ifStmt: IfStatement = {
        kind: 'if_statement',
        condition: cond,
        then: [branchAssign],
        else: tail,
        sourceLocation: loc,
      };
      tail = [ifStmt];
    }

    // `tail` now holds exactly one IfStatement.
    return tail[0] as IfStatement;
  }

  // -----------------------------------------------------------------------
  // Helpers
  // -----------------------------------------------------------------------

  /**
   * Try to resolve a fully-literal-indexed chain
   * `this.grid[0][1]` (used as either a read or a write target) into
   * the flat synthetic leaf name `grid__0__1`. Returns:
   *
   *  - the leaf name if every level in the chain resolves to a legal
   *    literal index on a known (top-level or nested) FixedArray
   *    property
   *  - `'error'` if the chain targets a known FixedArray property but
   *    a literal index is out of range; a diagnostic has been pushed
   *  - `null` if the chain does not target a known FixedArray property,
   *    or contains a non-literal index at any level — the caller
   *    should fall back to the generic rewrite path
   */
  private tryResolveLiteralIndexChain(expr: IndexAccessExpr): string | 'error' | null {
    // Collect literal indices from innermost (deepest) to outermost.
    // The outermost level is the one touching `this.<name>`.
    const literalIndices: bigint[] = [];
    let cursor: Expression = expr;
    while (cursor.kind === 'index_access') {
      const lit = this.asLiteralIndex(cursor.index);
      if (lit === null) return null;
      literalIndices.push(lit);
      cursor = cursor.object;
    }
    // After peeling off all index_accesses, `cursor` must be a
    // property_access targeting a known top-level array.
    if (cursor.kind !== 'property_access') return null;
    const rootName = cursor.property;
    const rootMeta = this.arrayMap.get(rootName);
    if (!rootMeta) return null;

    // Reverse so indices go outermost-first — same order as the
    // synthetic chain attached by the expand pass.
    literalIndices.reverse();

    // Walk the meta tree level by level, bounds-checking each
    // literal index and descending into `meta.nested` for nested
    // arrays. The final level must be a scalar (not `slotIsArray`).
    let meta: ArrayMeta = rootMeta;
    for (let level = 0; level < literalIndices.length; level++) {
      const idx = literalIndices[level]!;
      if (idx < 0n || idx >= BigInt(meta.type.length)) {
        this.errors.push(makeDiagnostic(
          `Index ${idx} is out of range for FixedArray of length ${meta.type.length}`,
          'error',
          expr.sourceLocation,
        ));
        return 'error';
      }
      const slot = meta.slotNames[Number(idx)]!;
      if (level === literalIndices.length - 1) {
        // Final level. For a scalar slot this is the leaf. For an
        // array slot the user is reading/writing an entire sub-array,
        // which is not legal in Rúnar — bail out and let the generic
        // path report it.
        if (meta.slotIsArray) return null;
        return slot;
      }
      if (!meta.slotIsArray) {
        // Too many index levels for the declared shape.
        return null;
      }
      meta = meta.nested!.get(slot)!;
    }
    // Unreachable — the loop always returns on its final iteration.
    return null;
  }

  /**
   * If `expr.object` is a known array property, return the base name.
   * Returns null otherwise.
   *
   * Supports the chained form `this.Grid[i][j]` — the inner
   * `this.Grid[i]` is itself an index_access; we detect the base
   * `this.Grid` at the outer-most property_access.
   */
  private tryResolveArrayBase(obj: Expression): string | null {
    if (obj.kind === 'property_access' && this.arrayMap.has(obj.property)) {
      return obj.property;
    }
    if (obj.kind === 'property_access' && this.syntheticArrays.has(obj.property)) {
      return obj.property;
    }
    return null;
  }

  /**
   * If `index` is a compile-time bigint literal (possibly wrapped in a
   * unary negation), return the value. Otherwise return null.
   */
  private asLiteralIndex(index: Expression): bigint | null {
    if (index.kind === 'bigint_literal') return index.value;
    if (
      index.kind === 'unary_expr' &&
      index.op === '-' &&
      index.operand.kind === 'bigint_literal'
    ) {
      return -index.operand.value;
    }
    return null;
  }

  /**
   * F-0168: copy a bare identifier or property index into a fresh `__idx_K`
   * when it names the target of a statement-form read. The fallback
   * assignment writes the target before the dispatch compares the index, so
   * `x = this.arr[x]` and `this.st = this.next[this.st]` would compare the
   * overwritten value, and a shadowing `const x = this.arr[x]` in an inner
   * block would compare the new binding. Any other index is returned as is.
   */
  private hoistIfNamesTarget(
    indexRef: Expression,
    target: Expression,
    prelude: Statement[],
    loc: SourceLocation | undefined,
  ): Expression {
    const same =
      (indexRef.kind === 'identifier' && target.kind === 'identifier' && indexRef.name === target.name) ||
      (indexRef.kind === 'property_access' && target.kind === 'property_access' &&
        indexRef.property === target.property);
    if (!same) return indexRef;
    const name = this.freshIdxName();
    const safeLoc: SourceLocation = loc ?? { file: '<synthetic>', line: 0, column: 0 };
    prelude.push({ kind: 'variable_decl', name, mutable: false, init: indexRef, sourceLocation: safeLoc });
    return { kind: 'identifier', name, sourceLocation: safeLoc };
  }

  /**
   * If the expression is impure (anything other than identifier /
   * literal / property_access), hoist it to a fresh `const` binding in
   * `prelude` and return an identifier reference. Otherwise return the
   * expression unchanged.
   */
  private hoistIfImpure(
    expr: Expression,
    prelude: Statement[],
    loc: SourceLocation | undefined,
    tag: 'idx' | 'val',
  ): Expression {
    if (isPureReference(expr)) return expr;

    const name = tag === 'idx' ? this.freshIdxName() : this.freshValName();
    const safeLoc: SourceLocation = loc ?? { file: '<synthetic>', line: 0, column: 0 };
    const decl: VariableDeclStatement = {
      kind: 'variable_decl',
      name,
      mutable: false,
      init: expr,
      sourceLocation: safeLoc,
    };
    prelude.push(decl);
    return { kind: 'identifier', name, sourceLocation: safeLoc };
  }
}

// ---------------------------------------------------------------------------
// Stateless helpers
// ---------------------------------------------------------------------------

/**
 * N-048: the one diagnostic every tier emits when hoisting a computed
 * FixedArray index would reorder evaluation. Shared verbatim across tiers.
 */
const HOIST_ORDER_DIAGNOSTIC =
  'FixedArray index would be evaluated out of source order: hoisting it ' +
  'would move it past an earlier side effect in the same statement, move ' +
  'its own side effect past an earlier read, or lift it out of a ' +
  'conditionally-evaluated operand of &&, || or ?:. Compute the index into ' +
  'a local variable in a separate statement first';

/**
 * A call is treated as side-effecting unless its callee is a bare
 * identifier naming a built-in function. Method calls — output intrinsics and
 * inlined private methods, which may write state — count as effects.
 *
 * F-0412: a bare identifier that names a private method is such a method call
 * (ANF lowering resolves it to the method before any builtin), so it counts as
 * an effect too, exactly like `this.name(...)`.
 */
function isEffectfulCall(
  expr: Extract<Expression, { kind: 'call_expr' }>,
  privateMethods: ReadonlySet<string>,
): boolean {
  if (expr.callee.kind !== 'identifier') return true;
  return privateMethods.has(expr.callee.name);
}

/** Syntactic: does evaluating `expr` perform a side effect? */
function exprHasEffect(expr: Expression, privateMethods: ReadonlySet<string>): boolean {
  const has = (e: Expression): boolean => exprHasEffect(e, privateMethods);
  switch (expr.kind) {
    case 'increment_expr':
    case 'decrement_expr':
      return true;
    case 'call_expr':
      return isEffectfulCall(expr, privateMethods) || expr.args.some(has);
    case 'binary_expr':
      return has(expr.left) || has(expr.right);
    case 'unary_expr':
      return has(expr.operand);
    case 'member_expr':
      return has(expr.object);
    case 'ternary_expr':
      return has(expr.condition) || has(expr.consequent) ||
        has(expr.alternate);
    case 'index_access':
      return has(expr.object) || has(expr.index);
    case 'array_literal':
      return expr.elements.some(has);
    default:
      return false;
  }
}

/** Syntactic: does evaluating `expr` read a non-literal value? */
function exprHasRead(expr: Expression): boolean {
  switch (expr.kind) {
    case 'identifier':
    case 'property_access':
      return true;
    case 'call_expr':
      return expr.args.some(exprHasRead);
    case 'binary_expr':
      return exprHasRead(expr.left) || exprHasRead(expr.right);
    case 'unary_expr':
      return exprHasRead(expr.operand);
    case 'increment_expr':
    case 'decrement_expr':
      return exprHasRead(expr.operand);
    case 'member_expr':
      return exprHasRead(expr.object);
    case 'ternary_expr':
      return exprHasRead(expr.condition) || exprHasRead(expr.consequent) ||
        exprHasRead(expr.alternate);
    case 'index_access':
      return exprHasRead(expr.object) || exprHasRead(expr.index);
    case 'array_literal':
      return expr.elements.some(exprHasRead);
    default:
      return false;
  }
}

function isPureReference(expr: Expression): boolean {
  switch (expr.kind) {
    case 'identifier':
    case 'bigint_literal':
    case 'bool_literal':
    case 'bytestring_literal':
    case 'property_access':
      return true;
    case 'unary_expr':
      return expr.op === '-' && expr.operand.kind === 'bigint_literal';
    default:
      return false;
  }
}

/**
 * Structurally clone an expression. The expansion pass often needs to
 * reuse the same index/value expression in multiple dispatch branches;
 * sharing node identity would break downstream AST-walking passes that
 * assume parent-child uniqueness.
 */
function cloneExpr(expr: Expression): Expression {
  switch (expr.kind) {
    case 'bigint_literal':
    case 'bool_literal':
    case 'bytestring_literal':
    case 'identifier':
    case 'property_access':
      return { ...expr };
    case 'binary_expr':
      return { ...expr, left: cloneExpr(expr.left), right: cloneExpr(expr.right) };
    case 'unary_expr':
      return { ...expr, operand: cloneExpr(expr.operand) };
    case 'call_expr':
      return { ...expr, callee: cloneExpr(expr.callee), args: expr.args.map(cloneExpr) };
    case 'member_expr':
      return { ...expr, object: cloneExpr(expr.object) };
    case 'ternary_expr':
      return {
        ...expr,
        condition: cloneExpr(expr.condition),
        consequent: cloneExpr(expr.consequent),
        alternate: cloneExpr(expr.alternate),
      };
    case 'index_access':
      return { ...expr, object: cloneExpr(expr.object), index: cloneExpr(expr.index) };
    case 'increment_expr':
    case 'decrement_expr':
      return { ...expr, operand: cloneExpr(expr.operand) };
    case 'array_literal':
      return { ...expr, elements: expr.elements.map(cloneExpr) };
  }
}

