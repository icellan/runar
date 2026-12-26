import type { Expression, Statement } from '../ir/runar-ast.js';

/**
 * How pass 4 must lower the array locals of one method body.
 *
 * A local array (`const k = [a, b]`, only ever read by `checkMultiSig`) has no
 * slot of its own: stack lowering keeps the NAMES of its elements and resolves
 * them where the array is read. Two source shapes break that.
 *
 *   - The array is reassigned in one arm of an `if` and read after it. There is
 *     no slot the arms could merge, so the read saw the array from before.
 *     Such an array is `scalar`: pass 4 binds each element as an ordinary local
 *     and rebuilds the array at every read.
 *   - An element is a local that is reassigned before the array is read. The
 *     read saw the new value. The element is copied when the array is built
 *     (`snapshots`).
 *
 * Every other array keeps the lowering, and the bytes, it always had.
 */
export interface ArrayLocalPlan {
  /** Source names of the arrays lowered element by element. */
  scalar: Set<string>;
  /** Array name -> the locals copied when that array is built. */
  snapshots: Map<string, Set<string>>;
}

/** One enclosing block of an event: a loop, or the then / else arm of an `if`. */
interface Block {
  id: number;
  kind: 'loop' | 'then' | 'else';
}

interface Event {
  kind: 'read' | 'decl' | 'assign';
  name: string;
  index: number;
  path: readonly Block[];
  value?: Expression;
}

const sameBlock = (a: Block, b: Block): boolean => a.id === b.id && a.kind === b.kind;

const isInside = (path: readonly Block[], block: Block): boolean => path.some((b) => sameBlock(b, block));

/** Whether `b` can run after `a`: later in the text, or in a later lap of a shared loop. */
function mayFollow(a: Event, b: Event): boolean {
  for (let i = 0; i < a.path.length && i < b.path.length; i++) {
    const pa = a.path[i]!;
    const pb = b.path[i]!;
    if (sameBlock(pa, pb)) {
      if (pa.kind === 'loop') return true;
      continue;
    }
    if (pa.id === pb.id) return false; // the two arms of one `if`
    break;
  }
  return b.index > a.index;
}

/** Record every read, declaration and assignment of a bare local, in source order. */
function collectEvents(
  body: readonly Statement[],
  readsOf: (expr: Expression, out: Set<string>) => void,
  endsWithReturn: (stmts: Statement[]) => boolean,
): Event[] {
  const events: Event[] = [];
  let nextBlock = 0;
  const reads = (expr: Expression, path: readonly Block[]): void => {
    const names = new Set<string>();
    readsOf(expr, names);
    for (const name of names) events.push({ kind: 'read', name, index: events.length, path });
  };
  const walk = (stmts: readonly Statement[], path: readonly Block[]): void => {
    for (let i = 0; i < stmts.length; i++) {
      const s = stmts[i]!;
      switch (s.kind) {
        case 'variable_decl':
          reads(s.init, path);
          events.push({ kind: 'decl', name: s.name, index: events.length, path, value: s.init });
          break;
        case 'assignment':
          reads(s.value, path);
          if (s.target.kind === 'identifier') {
            events.push({ kind: 'assign', name: s.target.name, index: events.length, path, value: s.value });
          } else {
            reads(s.target, path);
          }
          break;
        case 'if_statement': {
          reads(s.condition, path);
          const id = nextBlock++;
          walk(s.then, [...path, { id, kind: 'then' }]);
          // `lowerStatements` moves the statements after an early return into
          // the else arm.
          const nested = !s.else && i + 1 < stmts.length && endsWithReturn(s.then);
          const otherwise = nested ? stmts.slice(i + 1) : s.else;
          if (otherwise) walk(otherwise, [...path, { id, kind: 'else' }]);
          if (nested) return;
          break;
        }
        case 'for_statement': {
          reads(s.init.init, path);
          const inner: readonly Block[] = [...path, { id: nextBlock++, kind: 'loop' }];
          reads(s.condition, inner);
          walk(s.body, inner);
          break;
        }
        case 'return_statement':
          if (s.value) reads(s.value, path);
          break;
        case 'expression_statement':
          reads(s.expression, path);
          break;
      }
    }
  };
  walk(body, []);
  return events;
}

/** The array values an expression can evaluate to, looking through `?:`. */
function arraySources(expr: Expression): Expression[] {
  if (expr.kind === 'ternary_expr') return [...arraySources(expr.consequent), ...arraySources(expr.alternate)];
  return expr.kind === 'array_literal' || expr.kind === 'identifier' ? [expr] : [];
}

/**
 * Names are matched by their source spelling, so a shadowing declaration can
 * only add an array to the plan, which costs bytes and never correctness.
 *
 * `boundParams` are the parameters pass 4 binds as locals (those an inlined
 * helper reassigns). Any other parameter is read through a fresh copy.
 */
export function planArrayLocals(
  body: readonly Statement[],
  boundParams: readonly string[],
  readsOf: (expr: Expression, out: Set<string>) => void,
  endsWithReturn: (stmts: Statement[]) => boolean,
): ArrayLocalPlan {
  const plan: ArrayLocalPlan = { scalar: new Set(), snapshots: new Map() };
  const events = collectEvents(body, readsOf, endsWithReturn);
  const decls = events.filter((e) => e.kind === 'decl');
  const assigns = events.filter((e) => e.kind === 'assign');
  const reads = events.filter((e) => e.kind === 'read');
  const sites = [...decls, ...assigns].map((e) => ({ e, sources: arraySources(e.value!) }));

  // The locals that hold an array.
  const arrays = new Set<string>();
  const grow = (into: Set<string>, step: () => void): void => {
    for (let size = -1; size !== into.size;) {
      size = into.size;
      step();
    }
  };
  grow(arrays, () => {
    for (const { e, sources } of sites) {
      if (sources.some((v) => v.kind === 'array_literal' || (v.kind === 'identifier' && arrays.has(v.name)))) {
        arrays.add(e.name);
      }
    }
  });
  if (arrays.size === 0) return plan;

  const declaredOutside = (name: string, block: Block): boolean =>
    decls.some((d) => d.name === name && !isInside(d.path, block));

  for (const w of assigns) {
    if (!arrays.has(w.name)) continue;
    // `k = c ? [..] : [..]` is an assignment in both arms of an `if`.
    if (w.value!.kind === 'ternary_expr') plan.scalar.add(w.name);
    // Assigned in an arm, read outside that arm (or by its next lap).
    const arm = [...w.path].reverse().find((b) => b.kind !== 'loop');
    if (arm && declaredOutside(w.name, arm)
      && reads.some((r) => r.name === w.name && mayFollow(w, r) && (!isInside(r.path, arm) || r.index < w.index))) {
      plan.scalar.add(w.name);
    }
    // Built in one lap, read in the next before it is built again: the names of
    // its elements already mean the new lap's values.
    if (w.value!.kind === 'array_literal'
      && w.path.some((b) => b.kind === 'loop' && declaredOutside(w.name, b)
        && reads.some((r) => r.name === w.name && r.index < w.index && isInside(r.path, b)))) {
      plan.scalar.add(w.name);
    }
  }
  // The elements of an alias `k = j` are only known if `j` is scalar too.
  grow(plan.scalar, () => {
    for (const { e, sources } of sites) {
      if (!plan.scalar.has(e.name)) continue;
      for (const v of sources) if (v.kind === 'identifier' && arrays.has(v.name)) plan.scalar.add(v.name);
    }
  });

  const isLocal = (name: string): boolean => boundParams.includes(name) || decls.some((d) => d.name === name);
  for (const { e, sources } of sites) {
    if (!arrays.has(e.name) || plan.scalar.has(e.name)) continue;
    // Every array that may share this one's elements.
    const sharing = new Set([e.name]);
    grow(sharing, () => {
      for (const s of sites) {
        if (s.sources.some((v) => v.kind === 'identifier' && sharing.has(v.name))) sharing.add(s.e.name);
      }
    });
    for (const v of sources) {
      const names = v.kind === 'array_literal'
        ? v.elements.flatMap((x) => (x.kind === 'identifier' ? [x.name] : []))
        : v.kind === 'identifier' && plan.scalar.has(v.name) ? [v.name] : [];
      for (const name of names) {
        const changes = assigns.filter((w) => w.name === name && mayFollow(e, w));
        if (!isLocal(name) || !changes.some((w) => reads.some((r) => sharing.has(r.name) && mayFollow(w, r)))) continue;
        let set = plan.snapshots.get(e.name);
        if (!set) plan.snapshots.set(e.name, set = new Set());
        set.add(name);
      }
    }
  }
  return plan;
}
