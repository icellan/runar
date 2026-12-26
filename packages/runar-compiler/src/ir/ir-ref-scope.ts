/**
 * F-0164 (part A) — `--ir` operands must name an earlier binding on their
 * path, and property names must be unique.
 *
 * The rule refuses operands that name nothing earlier on their path (forward
 * refs, unknown names, an arm-only binding read after its `if`, a private
 * helper reading its caller's temporaries) and duplicate property names.
 *
 * KNOWN OPEN (F-0164 R2): the name-keyed `--ir` rules (F-286 Rabin key
 * provenance, D26 locktime taint) resolve an operand by NAME over the whole
 * method, while stack lowering resolves it by POSITION. An operand that names
 * a spender parameter directly (no `load_param`), followed by a dead
 * `n = load_const 7` on the same path, still looks like a trusted constant to
 * the Rabin rule while the script rolls the spender's `n` slot in as the
 * modulus. This rule cannot refuse that shape: honest frontend output has the
 * same structure (a parameter read, then rebound by a merge block). Closing it
 * needs the name-keyed rules to resolve by position, or the frontends to read
 * a shadowed parameter through `load_param`; that decision is with F-0001.
 *
 * Rules (program order, first refusal wins):
 *   S1  no two properties share a name;
 *   S2  every operand ref names a binding made EARLIER in the same block or
 *       an enclosing one, an enclosing loop's iterVar, or a parameter (always
 *       in scope: stack lowering seeds the stack with the parameters under
 *       their own names, and honest frontend output reads a parameter that a
 *       merge block rebinds later on the same path, e.g. n360's `Shadow`,
 *       `__merge$0 = load_const "@ref:count@local"`). Bindings made inside an
 *       `if` arm or a loop body do not escape it; the `if` / `loop` binding's
 *       own name is bound after it. Refs are the ones stack lowering's
 *       collectRefs reads, minus `load_param.name`: bin_op left/right,
 *       unary_op operand, call args, method_call args (its object is S4's),
 *       if cond, assert / update_prop value, check_preimage /
 *       deserialize_state preimage, add_output satoshis / stateValues /
 *       preimage (an absent, null or empty preimage is "none"),
 *       add_raw_output / add_data_output satoshis / scriptBytes,
 *       array_literal elements, and `load_const "@ref:<x>"`.
 * Every method is checked, private helpers and the constructor included.
 *
 * Strictly additive: it refuses nothing the frontends emit (measured over
 * every tier's `--emit-ir` for all conformance fixtures, both fold modes).
 * Placement keeps every existing diagnostic's precedence: S2 runs after every
 * other IR rule and before stack lowering; S1 runs after stack lowering, so a
 * refusal lowering raises (for instance an unknown builtin such as
 * bn254MultiPairing3, which this tier refuses only there) keeps its own
 * message. Go and Zig run both before lowering: Go refuses bn254 in an IR
 * rule, and Zig's refusal comes first too. It does NOT model same-path rebinding (honest IR rebinds
 * locals), a private helper's bindings left on the stack, or `load_param X`
 * reading a same-named binding.
 *
 * Diagnostics, shared verbatim by all seven tiers.
 */

import type { ANFBinding, ANFProgram, ANFValue } from './anf-ir.js';

export function duplicatePropertyMessage(prop: string): string {
  return (
    `IR validation: property '${prop}' is declared more than once; ` +
    'properties are resolved by name, so one declaration would stand in for the other'
  );
}

export function undefinedRefMessage(method: string, binding: string, ref: string): string {
  return (
    `IR validation: method '${method}': binding '${binding}' reads '${ref}', which no earlier binding on its path defines; ` +
    'an operand must name a binding made before it in the same or an enclosing block (a parameter is read through load_param)'
  );
}

/** The operand refs of one value, in collectRefs order (nested arms excluded). */
function operandRefs(value: ANFValue): unknown[] {
  const v = value as unknown as Record<string, unknown>;
  const list = (x: unknown): unknown[] => (Array.isArray(x) ? x : []);
  switch (value.kind) {
    case 'load_const':
      return typeof v.value === 'string' && v.value.startsWith('@ref:') ? [v.value.slice(5)] : [];
    case 'add_output':
      // An absent, null or empty preimage is "none" (the field is optional on
      // the wire; collectRefs and the six ports read it the same way).
      return [
        v.satoshis,
        ...list(v.stateValues),
        ...(typeof v.preimage === 'string' && v.preimage !== '' ? [v.preimage] : []),
      ];
    case 'add_raw_output':
    case 'add_data_output':
      return [v.satoshis, v.scriptBytes];
    case 'bin_op':
      return [v.left, v.right];
    case 'unary_op':
      return [v.operand];
    case 'call':
      return list(v.args);
    case 'method_call':
      // Args only: the object is not a value operand, and an unbound one
      // compiles (F-0159). S4 refuses an object that names a value.
      return list(v.args);
    case 'if':
      return [v.cond];
    case 'assert':
    case 'update_prop':
      return [v.value];
    case 'check_preimage':
    case 'deserialize_state':
      return [v.preimage];
    case 'array_literal':
      return list(v.elements);
    default:
      return [];
  }
}

function checkBlock(bindings: ANFBinding[] | undefined, outer: ReadonlySet<string>, method: string): void {
  const scope = new Set(outer);
  for (const b of bindings ?? []) {
    for (const ref of operandRefs(b.value)) {
      if (typeof ref !== 'string' || !scope.has(ref)) {
        throw new Error(undefinedRefMessage(method, b.name, String(ref)));
      }
    }
    if (b.value.kind === 'if') {
      checkBlock(b.value.then, scope, method);
      checkBlock(b.value.else, scope, method);
    } else if (b.value.kind === 'loop') {
      checkBlock(b.value.body, new Set([...scope, b.value.iterVar]), method);
    }
    scope.add(b.name);
  }
}

/** S1: property names are unique. Run after stack lowering (see header). */
export function assertIrUniquePropertyNames(program: ANFProgram): void {
  const seen = new Set<string>();
  for (const p of program.properties) {
    if (seen.has(p.name)) throw new Error(duplicatePropertyMessage(p.name));
    seen.add(p.name);
  }
}

export function helperParamPropertyMessage(method: string, param: string): string {
  return (
    `IR validation: method '${method}': parameter '${param}' has the name of a property; ` +
    `stack lowering resolves this.${param} by name and would read the argument, so the frontends bind it as '${param}@local'`
  );
}

/**
 * S3 (F-0409): a private method's parameter may not share a property's name.
 * Inlining pushes the argument under the parameter's name, and `load_prop` /
 * `load_param` resolve by name, so `this.<p>` inside the helper read the
 * argument. Every frontend binds such a parameter as `<p>@local` (N-016); this
 * is that rule on the `--ir` boundary. The constructor is exempt (its
 * parameters are named like the properties by design).
 */
function assertIrHelperParamNames(program: ANFProgram): void {
  const props = new Set(program.properties.map((p) => p.name));
  for (const m of program.methods) {
    if (m.isPublic || m.name === 'constructor') continue;
    for (const p of m.params) {
      if (props.has(p.name)) throw new Error(helperParamPropertyMessage(m.name, p.name));
    }
  }
}

export function localPropertyMessage(method: string, what: string, name: string): string {
  return (
    `IR validation: method '${method}': ${what} '${name}' has the name of a property; ` +
    `stack lowering resolves this.${name} by name and would read the ${what}, so the frontends bind it as '${name}@local'`
  );
}

/**
 * S3 for bindings (F-0987): no binding or loop variable of a method may have a
 * property's name. Its slot would answer `load_prop`, and the state continuation,
 * in place of the property. Every frontend spells such a local `<p>@local`.
 * Runs after stack lowering, so a refusal lowering raises keeps its own message.
 */
export function assertIrLocalNames(program: ANFProgram): void {
  const props = new Set(program.properties.map((p) => p.name));
  const walk = (bindings: ANFBinding[] | undefined, method: string): void => {
    for (const b of bindings ?? []) {
      if (props.has(b.name)) throw new Error(localPropertyMessage(method, 'binding', b.name));
      const v = b.value;
      if (v.kind === 'if') {
        walk(v.then, method);
        walk(v.else, method);
      } else if (v.kind === 'loop') {
        if (props.has(v.iterVar)) throw new Error(localPropertyMessage(method, 'loop variable', v.iterVar));
        walk(v.body, method);
      }
    }
  };
  for (const m of program.methods) if (m.name !== 'constructor') walk(m.body, m.name);
}

export function methodCallObjectMessage(method: string, binding: string, object: string): string {
  return (
    `IR validation: method '${method}': method_call '${binding}' has object '${object}', which is not bound to @this only; ` +
    `stack lowering drops the value of that name before the call`
  );
}

/**
 * S4 (F-0987): a method_call's object must be bound to `@this`, and to nothing
 * else, in its method. The object has no runtime value, so lowering drops the slot
 * of that name before it inlines the call. A value of that name was dropped, and a
 * later read then found an older one. A private method that does not bind the name
 * dropped its caller's value. An object that names nothing in the whole program
 * matches no slot and still compiles (F-0159, F-0164), unless it is empty or starts
 * with `_`, as unnamed and implicit slots do. The constructor is exempt.
 * Run again on the optimized program, which has bindings the EC optimizer named.
 */
export function assertIrMethodCallObjects(program: ANFProgram): void {
  const calls: Array<{ method: string; name: string; object: string; self: Set<string>; values: Set<string> }> = [];
  const taken = new Set(program.properties.map((p) => p.name));
  for (const m of program.methods) {
    if (m.name === 'constructor') continue;
    const values = new Set(m.params.map((p) => p.name));
    const self = new Set<string>();
    const walk = (bindings: ANFBinding[] | undefined): void => {
      for (const b of bindings ?? []) {
        const v = b.value;
        (v.kind === 'load_const' && v.value === '@this' ? self : values).add(b.name);
        if (v.kind === 'method_call') calls.push({ method: m.name, name: b.name, object: v.object, self, values });
        else if (v.kind === 'if') {
          for (const r of v.results ?? []) values.add(r);
          walk(v.then);
          walk(v.else);
        } else if (v.kind === 'loop') {
          values.add(v.iterVar);
          walk(v.body);
        }
      }
    };
    walk(m.body);
    for (const n of [...values, ...self]) taken.add(n);
  }
  for (const c of calls) {
    const thisOnly = c.self.has(c.object) && !c.values.has(c.object);
    if (!thisOnly && (taken.has(c.object) || /^(_|$)/.test(c.object))) {
      throw new Error(methodCallObjectMessage(c.method, c.name, c.object));
    }
  }
}

/** S3, S2 (per-path def-before-use), then S4, methods in program order; the first refusal wins. */
export function assertIrRefScope(program: ANFProgram): void {
  assertIrHelperParamNames(program);
  for (const m of program.methods) {
    checkBlock(m.body, new Set(m.params.map((p) => p.name)), m.name);
  }
  assertIrMethodCallObjects(program);
}
