import type { ANFBinding, ANFMethod, ANFProgram, ANFValue } from '../ir/index.js';

/**
 * #244: the state properties a public method may change. A property NOT in the
 * result keeps its value in every continuation the contract builds.
 *
 * Six ports follow this file (`invariant_state` / `InvariantState` in each
 * compiler); the artifact must be identical across them.
 *
 * A client reads the flag as "a fixed term of this instance", so every doubt
 * counts as "may change":
 *
 *   - Any reachable `update_prop` counts, `this.n = this.n` included. So for a
 *     property left out of the result, `load_prop` always reads the input value.
 *   - Each reachable `add_output` must carry, at the property's position, a name
 *     that resolves to `load_prop` of that same property.
 *   - ANF names are not unique: a branch or a loop can bind a local again. A
 *     name resolves only if the whole method gives it exactly one meaning;
 *     parameters and loop variables count as one.
 *
 * Only code reachable from a public method counts. A private helper that builds
 * outputs is already inlined; its stand-alone body is not called.
 */
export function changingStateProps(program: ANFProgram): Set<string> {
  const state = program.properties.filter(p => !p.readonly).map(p => p.name);
  const changing = new Set<string>();
  const methods = new Map(program.methods.map(m => [m.name, m]));
  const seen = new Set<string>();
  const allChange = (): void => state.forEach(n => changing.add(n));

  const visit = (method: ANFMethod): void => {
    if (seen.has(method.name)) return;
    seen.add(method.name);

    // null: bound more than once, or not by a binding.
    const defs = new Map<string, ANFValue | null>();
    const values: ANFValue[] = [];
    const define = (name: string, value: ANFValue | null): void => {
      defs.set(name, defs.has(name) ? null : value);
    };
    const collect = (body: ANFBinding[]): void => {
      for (const { name, value } of body) {
        define(name, value);
        values.push(value);
        if (value.kind === 'if') {
          collect(value.then);
          collect(value.else);
        } else if (value.kind === 'loop') {
          define(value.iterVar, null);
          collect(value.body);
        }
      }
    };
    for (const p of method.params) define(p.name, null);
    collect(method.body);

    /** The property whose value `name` holds, if that is certain. */
    const propOf = (name: string): string | undefined => {
      let ref = name;
      for (let hops = 0; hops <= defs.size; hops++) {
        const def = defs.get(ref);
        if (def?.kind === 'load_prop') return def.name;
        if (def?.kind !== 'load_const' || typeof def.value !== 'string' || !def.value.startsWith('@ref:')) return undefined;
        ref = def.value.slice('@ref:'.length);
      }
      return undefined;
    };

    for (const value of values) {
      if (value.kind === 'update_prop') {
        changing.add(value.name);
      } else if (value.kind === 'add_output') {
        if (value.stateValues.length !== state.length) allChange();
        else state.forEach((n, i) => { if (propOf(value.stateValues[i]!) !== n) changing.add(n); });
      } else if (value.kind === 'method_call') {
        const callee = methods.get(value.method);
        if (callee) visit(callee);
        else allChange();
      } else if (value.kind === 'raw_script') {
        allChange();
      }
    }
  };

  for (const m of program.methods) if (m.isPublic && m.name !== 'constructor') visit(m);
  return changing;
}
