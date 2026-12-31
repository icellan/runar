/**
 * Statements in a constructor body, or in a `.runar.go` / `.runar.rs` `init()`, that
 * no compiled contract would carry.
 *
 * The constructor body is not compiled into the locking script. One statement in
 * it sets a value: a top-level `this.p = x`, where `x` is a constructor
 * parameter, which gives `p` its deploy-time slot. Every other write used to
 * vanish without a word: `c: bigint = 0n` with `this.c = 5n` in the constructor
 * deployed 0, and `if (c > 5n) { c = 5n; } this.c = c;` deployed the argument
 * unclamped.
 *
 * `findIgnoredConstructorWrites` returns every such write, following calls to the
 * contract's own methods. A bare name counts as a write when it is a parameter
 * or a property (`.runar.sol` writes `c++` for `this.c++`) and no local of that
 * name is in scope. A property that has no initializer and is never assigned a
 * parameter is left out for its top-level writes: the "has no deploy-time value"
 * check already refuses it.
 *
 * An output intrinsic (`this.addOutput(...)`) reached from the constructor is
 * reported too: the constructor adds no output.
 *
 * An `assert` reached from the constructor is reported too: it does not check the
 * deployment arguments.
 *
 * A call to any other built-in is reported too, whether or not its value is used:
 * `safediv(1n, k)` looks like a zero check and checks nothing.
 *
 * The rule and the sentences are identical in all seven tiers.
 */

import type { ContractNode, Expression, SourceLocation, Statement } from '../ir/index.js';

/** A statement in `init()` other than `property = value`. */
export const INIT_STATEMENT_MESSAGE =
  "init() may contain only 'property = value' assignments to declared properties; any other statement in it would be ignored";

/**
 * An exported `Init()` without parameters in `.runar.go`. It lowers to the name of
 * the `init()` hook and would be consumed as one, not kept as a public method (F-0093).
 */
export const INIT_EXPORTED_MESSAGE =
  'exported Init() is not the property-initializer hook: name it init() (unexported) to set ' +
  'property defaults, or give it parameters to make it a public method';

const OUTPUT_INTRINSICS: ReadonlySet<string> = new Set(['addOutput', 'addRawOutput', 'addDataOutput']);

export interface IgnoredConstructorStatement {
  kind: 'write' | 'output' | 'assert' | 'call';
  /**
   * The property or the constructor parameter that the source writes, or the
   * output intrinsic or the built-in it calls, or 'assert'.
   */
  name: string;
  loc: SourceLocation;
}

export function findIgnoredConstructorWrites(contract: ContractNode): IgnoredConstructorStatement[] {
  const ctor = contract.constructor;
  const methods = new Map(contract.methods.map((m) => [m.name, m]));
  const paramNames = new Set(ctor.params.map((p) => p.name));
  const initialized = new Set(contract.properties.filter((p) => p.initializer).map((p) => p.name));
  const paramFed = new Set<string>();
  for (const s of ctor.body) {
    if (s.kind === 'assignment' && s.target.kind === 'property_access' && isParam(s.value, paramNames, paramNames)) {
      paramFed.add(s.target.property);
    }
  }

  const out: IgnoredConstructorStatement[] = [];
  const calls: Array<{ name: string; loc: SourceLocation }> = [];
  /** Set while a called method is walked: its writes are reported at the call. */
  let callLoc: SourceLocation | null = null;

  const write = (target: Expression, names: ReadonlySet<string>, loc: SourceLocation): void => {
    let t = target;
    while (t.kind === 'index_access') t = t.object;
    if (t.kind === 'property_access') out.push({ kind: 'write', name: t.property, loc: callLoc ?? loc });
    else if (t.kind === 'identifier' && names.has(t.name)) out.push({ kind: 'write', name: t.name, loc: callLoc ?? loc });
  };

  const expr = (e: Expression, names: ReadonlySet<string>, loc: SourceLocation): void => {
    switch (e.kind) {
      case 'increment_expr':
      case 'decrement_expr':
        write(e.operand, names, e.sourceLocation ?? loc);
        expr(e.operand, names, loc);
        break;
      case 'binary_expr':
        expr(e.left, names, loc);
        expr(e.right, names, loc);
        break;
      case 'unary_expr':
        expr(e.operand, names, loc);
        break;
      case 'call_expr': {
        const c = e.callee;
        const name = c.kind === 'identifier' ? c.name
          : c.kind === 'property_access' || c.kind === 'member_expr' ? c.property : null;
        const baseCall = c.kind === 'identifier' && c.name === 'super'; // runs no method of the contract
        if (name !== null && !baseCall && methods.has(name)) calls.push({ name, loc: callLoc ?? loc });
        if (name !== null && c.kind !== 'identifier' && OUTPUT_INTRINSICS.has(name)) {
          out.push({ kind: 'output', name, loc: callLoc ?? loc });
        }
        const builtin = c.kind === 'identifier' ? c.name !== 'super' && c.name !== 'assert' : name === 'getStateScript';
        if (builtin && name !== null && !methods.has(name)) out.push({ kind: 'call', name, loc: callLoc ?? loc });
        if (c.kind === 'identifier' && c.name === 'assert') out.push({ kind: 'assert', name: c.name, loc: callLoc ?? loc });
        expr(c, names, loc);
        for (const a of e.args) expr(a, names, loc);
        break;
      }
      case 'member_expr':
        expr(e.object, names, loc);
        break;
      case 'ternary_expr':
        expr(e.condition, names, loc);
        expr(e.consequent, names, loc);
        expr(e.alternate, names, loc);
        break;
      case 'index_access':
        expr(e.object, names, loc);
        expr(e.index, names, loc);
        break;
      case 'array_literal':
        for (const el of e.elements) expr(el, names, loc);
        break;
      default:
        break;
    }
  };

  const statement = (s: Statement, names: ReadonlySet<string>, top: boolean): void => {
    const loc = s.sourceLocation;
    switch (s.kind) {
      case 'variable_decl':
        expr(s.init, names, loc);
        break;
      case 'assignment': {
        const prop = top && s.target.kind === 'property_access' ? s.target.property : null;
        const handled = prop !== null
          && (isParam(s.value, paramNames, names) || (!initialized.has(prop) && !paramFed.has(prop)));
        if (!handled) write(s.target, names, loc);
        // A call as the target (`abs(a) = 5n`) is refused by the type checker.
        if (s.target.kind !== 'call_expr') expr(s.target, names, loc);
        expr(s.value, names, loc);
        break;
      }
      case 'if_statement':
        expr(s.condition, names, loc);
        block(s.then, names, false);
        if (s.else) block(s.else, names, false);
        break;
      case 'for_statement': {
        expr(s.init.init, names, loc);
        const inner = without(names, s.init.name);
        expr(s.condition, inner, loc);
        statement(s.update, inner, false);
        block(s.body, inner, false);
        break;
      }
      case 'return_statement':
        if (s.value) expr(s.value, names, loc);
        break;
      case 'expression_statement':
        expr(s.expression, names, loc);
        break;
    }
  };

  const block = (stmts: readonly Statement[], names: ReadonlySet<string>, top: boolean): void => {
    let scope = names;
    for (const s of stmts) {
      statement(s, scope, top);
      if (s.kind === 'variable_decl') scope = without(scope, s.name);
    }
  };

  block(ctor.body, new Set([...paramNames, ...contract.properties.map((p) => p.name)]), true);
  const visited = new Set<string>();
  while (calls.length > 0) {
    const call = calls.shift()!;
    if (visited.has(call.name)) continue;
    visited.add(call.name);
    callLoc = call.loc;
    block(methods.get(call.name)!.body, new Set(), false);
  }
  return out;
}

/** `e` is a bare constructor parameter that no local shadows. */
function isParam(e: Expression, params: ReadonlySet<string>, inScope: ReadonlySet<string>): boolean {
  return e.kind === 'identifier' && params.has(e.name) && inScope.has(e.name);
}

function without(names: ReadonlySet<string>, name: string): ReadonlySet<string> {
  if (!names.has(name)) return names;
  const out = new Set(names);
  out.delete(name);
  return out;
}
