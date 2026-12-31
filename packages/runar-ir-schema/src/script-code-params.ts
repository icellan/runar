/**
 * F-0204 / F-0250: the artifact's `scriptCodeParams` and `scriptCodePaths`,
 * computed from the final ANF. Identical in all seven compilers.
 *
 * A BIP-143 digest covers the script after the last OP_CODESEPARATOR executed
 * before the OP_CHECKSIG. `checkPreimage` emits one, so which part a signature
 * covers depends on the statement order, which only the compiler sees.
 */
import type { ANFBinding, ANFMethod, ANFProgram } from './anf-ir.js';
import type { ScriptCodeParam, ScriptCodePath } from './artifact.js';

/** `separator` value: no OP_CODESEPARATOR ran before the check. */
export const SCRIPT_CODE_WHOLE = -1;
/** `separator` value: checked against more than one part of the script, whatever path a spend takes. */
export const SCRIPT_CODE_UNDECIDED = -2;

type Taint = ReadonlySet<string>;
type Env = Map<string, Taint>;
const NONE: Taint = new Set();
/** In a Taint: on another path the value holds none of these params. */
const MAYBE = '?';
const union = (a: Taint, b: Taint): Taint => (b.size === 0 ? a : a.size === 0 ? b : new Set([...a, ...b]));
/** What a value holds after two paths meet. */
const join = (a: Taint, b: Taint): Taint =>
  a.size === 0 && b.size === 0 ? a : union(union(a, b), a.size === 0 || b.size === 0 ? new Set([MAYBE]) : NONE);

/** Sig params checked together on one path, as ascending positions among the method's Sig params. */
type Path = readonly number[];
/** More paths than this: record one empty path, which says that nothing is known. */
const MAX_PATHS = 64;
/** Drops duplicates and each path that holds all params of another one. */
const settle = (paths: Path[]): Path[] => {
  const distinct = [...new Map(paths.map((p) => [p.join(), p])).values()];
  const least = distinct.filter((p) => !distinct.some((q) => q !== p && q.every((i) => p.includes(i))));
  return least;
};
const comparePaths = (a: Path, b: Path): number => {
  const i = a.findIndex((x, k) => x !== b[k]);
  return (a[i] ?? 0) - (b[i] ?? 0);
};

/**
 * `params`: one entry per Sig / SigHashPreimage param of a public method that reaches a
 * checkSig / checkMultiSig / checkPreimage, in method then param order.
 *
 * Follows local aliases, branch results, array literals, private helpers and
 * unrolled loops. Empty (the field is left out, and an SDK behaves as for an
 * artifact that predates it) when the script has no separator, when a
 * raw_script holds the byte 0xab, and for a StatefulSmartContract whose entries
 * all equal what the lookup by method index gives. A method whose checkPreimage
 * argument is not one SigHashPreimage param gets no entries, and neither does a
 * method whose part depends on the branch a spend takes: an SDK cannot see the
 * branch, so it must not refuse what one of its spends can satisfy. Params with
 * different parts, or one with SCRIPT_CODE_UNDECIDED, are recorded only when
 * every path needs both.
 *
 * `paths`: for a recorded method whose Sig params have different parts, the
 * sets of Sig params that one path checks together, without those that contain
 * a smaller one. Conditions are not compared, so a listed path may be one that
 * no spend takes; a check of one of several params gives a path for each.
 */
export function scriptCodeParams(
  anf: ANFProgram, codeSeparatorCount: number,
): { params: ScriptCodeParam[]; paths: ScriptCodePath[] } {
  const none = { params: [], paths: [] };
  if (codeSeparatorCount === 0) return none;
  const helpers = new Map<string, ANFMethod>();
  for (const m of anf.methods) if (!m.isPublic && m.name !== 'constructor') helpers.set(m.name, m);

  let rawSeparator = false;
  const scanMemo = new Map<string, boolean>();
  /** Does this body (helpers included) contain a check_preimage? */
  const hasCheck = (body: ANFBinding[]): boolean => {
    let found = false;
    for (const { value: v } of body) {
      if (v.kind === 'check_preimage') found = true;
      else if (v.kind === 'raw_script' && /^(?:..)*ab/i.test(v.bytes)) rawSeparator = true;
      else if (v.kind === 'if') found = [hasCheck(v.then), hasCheck(v.else)].includes(true) || found;
      else if (v.kind === 'loop') found = hasCheck(v.body) || found;
      else if (v.kind === 'method_call' && helpers.has(v.method)) {
        if (!scanMemo.has(v.method)) {
          scanMemo.set(v.method, false); // recursion is rejected by the validator
          scanMemo.set(v.method, hasCheck(helpers.get(v.method)!.body));
        }
        found = scanMemo.get(v.method)! || found;
      }
    }
    return found;
  };

  let emitted = 0; // separators written so far, in script order
  let prologue = false;
  let sites = new Map<string, Set<number>>();
  let preimages: Taint[] = [];
  let typeOf = new Map<string, string>();
  /** `<param or type> <separator>` for each check that every path so far has made. */
  let must = new Set<string>();
  let sigs: string[] = [];
  let paths: Path[] = [];
  let pathsUnknown = false;

  const setPaths = (next: Path[]) => {
    paths = settle(next);
    if (paths.length > MAX_PATHS) pathsUnknown = true;
    if (pathsUnknown) paths = [[]];
  };
  /** A signature check that reads one of the params in `t`. */
  const extendPaths = (t: Taint) => {
    if (t.size === 0 || pathsUnknown) return;
    const read = [...t].map((p) => sigs.indexOf(p));
    setPaths(paths.flatMap((path) => read.map(
      (i) => (i < 0 || path.includes(i) ? path : [...path, i].sort((a, b) => a - b)),
    )));
  };

  const lastOf = (body: ANFBinding[], env: Env): Taint => env.get(body[body.length - 1]?.name ?? '') ?? NONE;

  /** Walks one body; returns the separator in force after it. */
  const walk = (body: ANFBinding[], env: Env, at: number): number => {
    let state = at;
    /** Array literals of this body, element by element: checkMultiSig checks them all. */
    const elements = new Map<string, Taint[]>();
    const of = (ref: string): Taint => env.get(ref) ?? NONE;
    const check = (t: Taint) => {
      for (const p of t) sites.set(p, (sites.get(p) ?? new Set()).add(state));
      if (t.has(MAYBE) || state === SCRIPT_CODE_UNDECIDED) return;
      for (const p of t) must.add(`${typeOf.get(p)} ${state}`);
      if (t.size === 1) must.add(`param ${[...t][0]} ${state}`);
    };
    for (const b of body) {
      const v = b.value;
      let out: Taint = NONE;
      switch (v.kind) {
        case 'load_const':
          if (typeof v.value === 'string' && v.value.startsWith('@ref:')) out = of(v.value.slice(5));
          break;
        case 'load_param':
          out = of(`param ${v.name}`);
          break;
        case 'array_literal':
          for (const e of v.elements) out = union(out, of(e));
          elements.set(b.name, v.elements.map(of));
          break;
        case 'bin_op':
          out = union(of(v.left), of(v.right));
          break;
        case 'unary_op':
          out = of(v.operand);
          break;
        case 'call':
          if (v.func === 'checkSig' || v.func === 'checkMultiSig') {
            if (v.args[0] !== undefined) {
              check(of(v.args[0]));
              for (const t of elements.get(v.args[0]) ?? [of(v.args[0])]) extendPaths(t);
            }
          } else {
            for (const a of v.args) out = union(out, of(a));
          }
          break;
        case 'check_preimage':
          if (!prologue) state = emitted++;
          preimages.push(of(v.preimage));
          check(of(v.preimage));
          break;
        case 'method_call': {
          const helper = helpers.get(v.method);
          if (!helper) break;
          const inner: Env = new Map();
          helper.params.forEach((p, i) => inner.set(`param ${p.name}`, v.args[i] === undefined ? NONE : of(v.args[i]!)));
          state = walk(helper.body, inner, state);
          out = lastOf(helper.body, inner);
          break;
        }
        case 'if': {
          const thenEnv: Env = new Map(env);
          const elseEnv: Env = new Map(env);
          const before = must;
          const pathsBefore = paths;
          must = new Set(before);
          const thenState = walk(v.then, thenEnv, state);
          const afterThen = must;
          const thenPaths = paths;
          must = new Set(before);
          paths = pathsBefore;
          const elseState = walk(v.else, elseEnv, state);
          must = new Set([...must].filter((k) => afterThen.has(k)));
          setPaths([...thenPaths, ...paths]);
          for (const k of new Set([...thenEnv.keys(), ...elseEnv.keys()])) {
            env.set(k, join(thenEnv.get(k) ?? NONE, elseEnv.get(k) ?? NONE));
          }
          out = join(lastOf(v.then, thenEnv), lastOf(v.else, elseEnv));
          state = thenState === elseState ? thenState : SCRIPT_CODE_UNDECIDED;
          break;
        }
        case 'loop':
          if (hasCheck(v.body)) {
            for (let i = 0; i < v.count; i++) state = walk(v.body, env, state);
          } else if (v.count > 0) {
            // No separator inside: repeat only until the aliases settle.
            for (let size = -1; ;) {
              const before: Env = new Map(env);
              walk(v.body, env, state);
              let total = 0;
              for (const [k, t] of before) env.set(k, join(env.get(k) ?? NONE, t));
              for (const t of env.values()) total += t.size;
              if (total === size) break;
              size = total;
            }
          }
          break;
        default:
          break;
      }
      env.set(b.name, out);
    }
    return state;
  };

  const run = (): { params: ScriptCodeParam[]; paths: ScriptCodePath[] } => {
    emitted = 0;
    const entries: ScriptCodeParam[] = [];
    const together: ScriptCodePath[] = [];
    for (const m of anf.methods) {
      if (!m.isPublic || m.name === 'constructor') continue;
      sites = new Map();
      preimages = [];
      must = new Set();
      sigs = m.params.filter((p) => p.type === 'Sig').map((p) => p.name);
      paths = [[]];
      pathsUnknown = false;
      typeOf = new Map(m.params.map((p) => [p.name, p.type]));
      const env: Env = new Map(m.params.map((p) => [`param ${p.name}`, new Set([p.name])]));
      walk(m.body, env, prologue ? 0 : SCRIPT_CODE_WHOLE);
      if (preimages.some((t) => t.size !== 1 || typeOf.get([...t][0]!) !== 'SigHashPreimage')) continue;
      // Does every path check this param, or this type, at two parts?
      const conflicts = (key: string) => [...must].filter((k) => k.startsWith(`${key} `)).length > 1;
      const partsOf = new Map<string, Set<number>>([['Sig', new Set()], ['SigHashPreimage', new Set()]]);
      const own: ScriptCodeParam[] = [];
      let branchDependent = false;
      for (const p of m.params) {
        const seen = sites.get(p.name);
        const parts = partsOf.get(p.type);
        if (!seen || !parts) continue;
        let separator = SCRIPT_CODE_UNDECIDED;
        if (seen.size === 1) separator = [...seen][0]!;
        else if (!conflicts(`param ${p.name}`)) branchDependent = true;
        if (seen.has(SCRIPT_CODE_UNDECIDED)) branchDependent = true;
        parts.add(separator);
        own.push({ method: m.name, param: p.name, separator });
      }
      for (const [type, parts] of partsOf) if (parts.size > 1 && !conflicts(type)) branchDependent = true;
      if (branchDependent) continue;
      entries.push(...own);
      if (partsOf.get('Sig')!.size > 1) {
        for (const path of [...paths].sort(comparePaths)) together.push({ method: m.name, params: path.map((i) => sigs[i]!) });
      }
    }
    return { params: entries, paths: together };
  };

  for (const m of anf.methods) hasCheck(m.body);
  if (rawSeparator) return none;
  const stateful = anf.parentClass === 'StatefulSmartContract';
  let result = run();
  if (emitted !== codeSeparatorCount) {
    // One separator at the start of the script serves every method.
    if (!stateful || codeSeparatorCount !== 1) return none;
    prologue = true;
    result = run();
  }
  if (stateful) {
    const names = anf.methods.filter((m) => m.isPublic && m.name !== 'constructor').map((m) => m.name);
    const legacy = (method: string): number => {
      const i = names.indexOf(method);
      return i < codeSeparatorCount ? i : 0;
    };
    if (result.params.every((e) => e.separator === legacy(e.method))) return none;
  }
  return result;
}
