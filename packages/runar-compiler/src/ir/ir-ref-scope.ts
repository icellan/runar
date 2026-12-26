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

export function ifResultsMessage(method: string, binding: string, prop: string): string {
  return (
    `IR validation: method '${method}': if '${binding}' has an arm that writes this.${prop}, but its results do not list '${prop}'; ` +
    `stack lowering keeps only the listed values, so the write would be lost`
  );
}

/**
 * For S5: the properties a call to each method writes, itself or through the methods
 * it calls. The value says whether every such write sits in an `if` with results or
 * without an else arm: lowering then replaces the property's slot at the end of that
 * `if`, so the write is not a slot the calling arm leaves behind.
 */
function calledWrites(program: ANFProgram): Map<string, Map<string, boolean>> {
  const writes = new Map(program.methods.map((m) => [m.name, new Map<string, boolean>()]));
  /** Adds what `bindings` write to `into`; true if that changed it. */
  const scan = (bindings: ANFBinding[] | undefined, inPlace: boolean, into: Map<string, boolean>): boolean => {
    let changed = false;
    const add = (prop: string, kept: boolean): void => {
      if (into.has(prop) && (kept || into.get(prop) === false)) return;
      into.set(prop, kept);
      changed = true;
    };
    for (const { value: v } of bindings ?? []) {
      if (v.kind === 'update_prop') add(v.name, inPlace);
      else if (v.kind === 'method_call') {
        for (const [prop, kept] of writes.get(v.method) ?? []) add(prop, inPlace || kept);
      } else if (v.kind === 'loop') changed = scan(v.body, inPlace, into) || changed;
      else if (v.kind === 'if') {
        const kept = inPlace || v.else.length === 0 || (v.results ?? []).length > 0;
        changed = scan(v.then, kept, into) || changed;
        changed = scan(v.else, kept, into) || changed;
      }
    }
    return changed;
  };
  for (let changed = true; changed; ) {
    changed = false;
    for (const m of program.methods) changed = scan(m.body, false, writes.get(m.name)!) || changed;
  }
  return writes;
}

/**
 * S5: the `results` of an `if` must list every property its arms write, nested `if`
 * arms, loop bodies and the private methods the arms call included. Stack lowering
 * trims each arm to the listed results, so an unlisted write was dropped and the state
 * continuation committed to the old value. Without a list, both arms of an `if` with an
 * else arm must write the property themselves, not in a nested block or a called method;
 * a called method may also write it where lowering replaces the slot (see
 * calledWrites), which is how the frontends emit a ternary that calls one. Without an
 * else arm lowering keeps the old values by name. The frontends build the list from the
 * same walk. The constructor is exempt.
 * Runs after stack lowering, so a refusal lowering raises keeps its own message.
 */
export function assertIrIfResults(program: ANFProgram): void {
  const called = calledWrites(program);
  /** A write of `prop`; `kept` only for one a called method makes, from calledWrites. */
  type Write = { prop: string; kept?: boolean };
  /** Whether one of `bindings` itself, not one nested in it, writes `prop`. */
  const writes = (bindings: ANFBinding[], prop: string): boolean =>
    bindings.some((b) => b.value.kind === 'update_prop' && b.value.name === prop);
  /** Every write `bindings` make, in program order. Also checks each `if` in them. */
  const walk = (bindings: ANFBinding[] | undefined, method: string): Write[] => {
    const written: Write[] = [];
    for (const b of bindings ?? []) {
      const v = b.value;
      if (v.kind === 'update_prop') written.push({ prop: v.name });
      else if (v.kind === 'method_call') {
        const callee = called.get(v.method);
        for (const { name } of program.properties) if (callee?.has(name)) written.push({ prop: name, kept: callee.get(name) });
      } else if (v.kind === 'loop') written.push(...walk(v.body, method));
      else if (v.kind === 'if') {
        const inArms = [...walk(v.then, method), ...walk(v.else, method)];
        const results = v.results ?? [];
        const kept = (w: Write): boolean => {
          if (results.length > 0) return results.includes(w.prop);
          if (v.else.length === 0 || w.kept === true) return true;
          return w.kept === undefined && writes(v.then, w.prop) && writes(v.else, w.prop);
        };
        const lost = inArms.find((w) => !kept(w));
        if (lost !== undefined) throw new Error(ifResultsMessage(method, b.name, lost.prop));
        written.push(...inArms);
      }
    }
    return written;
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
 * One value of the name is allowed: a binding in the other arm of an `if` around the
 * call, when the call is the first one after an `@this` load in its own block. The
 * frontends number both arms from the same temporary, and the drop then takes that load.
 * Run again on the optimized program, which has bindings the EC optimizer named.
 */
export function assertIrMethodCallObjects(program: ANFProgram): void {
  const calls: Array<{ method: string; name: string; object: string; ok: () => boolean }> = [];
  const taken = new Set(program.properties.map((p) => p.name));
  for (const m of program.methods) {
    if (m.name === 'constructor') continue;
    // Where each value is bound: `n` / `-n` for the then / else arm of the n-th `if`.
    const values = new Map<string, number[][]>();
    const addValue = (name: string, arms: number[]): void => {
      const at = values.get(name);
      if (at) at.push(arms);
      else values.set(name, [arms]);
    };
    for (const p of m.params) addValue(p.name, []);
    let ifs = 0;
    const self = new Set<string>();
    const walk = (bindings: ANFBinding[] | undefined, arms: number[]): void => {
      const loads = new Set<string>(); // `@this` loads of this block that no call used yet
      for (const b of bindings ?? []) {
        const v = b.value;
        if (v.kind === 'method_call') {
          const object = v.object;
          const ownLoad = loads.delete(object);
          const elsewhere = (at: number[]): boolean => ownLoad && at.some((a) => arms.includes(-a));
          calls.push({ method: m.name, name: b.name, object, ok: () => self.has(object) && (values.get(object) ?? []).every(elsewhere) });
        } else if (v.kind === 'if') {
          const id = ++ifs;
          for (const r of v.results ?? []) addValue(r, arms);
          walk(v.then, [...arms, id]);
          walk(v.else, [...arms, -id]);
        } else if (v.kind === 'loop') {
          addValue(v.iterVar, arms);
          walk(v.body, arms);
        }
        if (v.kind === 'load_const' && v.value === '@this') {
          self.add(b.name);
          loads.add(b.name);
        } else {
          addValue(b.name, arms);
          loads.delete(b.name);
        }
      }
    };
    walk(m.body, []);
    for (const n of [...values.keys(), ...self]) taken.add(n);
  }
  for (const c of calls) {
    if (!c.ok() && (taken.has(c.object) || /^(_|$)/.test(c.object))) {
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
