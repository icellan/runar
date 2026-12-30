/**
 * F-0935 (warning): a key listed twice in one `checkMultiSig` key list.
 *
 * OP_CHECKMULTISIG treats every entry of the list as a separate key, so the
 * holder of a key listed twice can supply two of the required signatures. This
 * can be meant (a weighted signer), so it is a warning. The six native tiers
 * carry the same rule and the same text.
 *
 * The rule reads the source only: the same parameter, local, property, array
 * element with a literal index, or key literal, written twice in one array
 * literal. It follows an array literal through a local and both arms of a
 * ternary, but not into a private method, and it cannot know that two different
 * names hold one key.
 */
import type { ContractNode, Expression, Statement } from '../ir/index.js';
import type { CompilerDiagnostic } from '../errors.js';
import { makeDiagnostic } from '../errors.js';

/** F-0935: the shared warning text. */
export function repeatedMultiSigKeyMessage(method: string, key: string): string {
  return (
    `checkMultiSig() in method '${method}' lists the key '${key}' more than once; each listing counts as a ` +
    `separate key, so the holder of that key can supply more than one of the required signatures`
  );
}

/** What names a key: `id` is equal for equal keys, `shown` goes in the text. */
function keyOf(e: Expression): { id: string; shown: string } | undefined {
  switch (e.kind) {
    case 'identifier':
      return { id: `local ${e.name}`, shown: e.name };
    case 'property_access':
      return { id: `this ${e.property}`, shown: e.property };
    case 'bytestring_literal':
      return { id: `hex ${e.value.toLowerCase()}`, shown: e.value.toLowerCase() };
    case 'index_access': {
      const base = keyOf(e.object);
      if (!base || e.index.kind !== 'bigint_literal') return undefined;
      return { id: `${base.id}[${e.index.value}]`, shown: `${base.shown}[${e.index.value}]` };
    }
    default:
      return undefined;
  }
}

/** The F-0935 warnings of a contract, in source order. */
export function repeatedMultiSigKeyWarnings(contract: ContractNode): CompilerDiagnostic[] {
  const out: CompilerDiagnostic[] = [];
  for (const method of contract.methods) {
    /**
     * Every array literal a local was given so far. Sets by identity: `k = k`
     * or `c ? k : k` must not grow them.
     */
    const lists = new Map<string, Set<Expression[]>>();
    /** The literals already checked in this method. */
    const checked = new Set<Expression[]>();

    const collect = (e: Expression, into: Set<Expression[]>): void => {
      switch (e.kind) {
        case 'array_literal':
          into.add(e.elements);
          break;
        case 'identifier':
          lists.get(e.name)?.forEach((l) => into.add(l));
          break;
        case 'ternary_expr':
          collect(e.consequent, into);
          collect(e.alternate, into);
          break;
      }
    };
    const give = (name: string, value: Expression): void => {
      let into = lists.get(name);
      if (!into) lists.set(name, (into = new Set()));
      collect(value, into);
    };
    const check = (keys: Expression[]): void => {
      if (checked.has(keys)) return;
      checked.add(keys);
      const seen = new Set<string>();
      for (const k of keys) {
        const key = keyOf(k);
        if (!key) continue;
        if (!seen.has(key.id)) {
          seen.add(key.id);
          continue;
        }
        const warning = makeDiagnostic(repeatedMultiSigKeyMessage(method.name, key.shown), 'warning');
        if (!out.some((d) => d.message === warning.message)) out.push(warning);
      }
    };
    const expr = (e: Expression): void => {
      switch (e.kind) {
        case 'call_expr':
          expr(e.callee);
          e.args.forEach(expr);
          if (e.callee.kind === 'identifier' && e.callee.name === 'checkMultiSig' && e.args.length === 2) {
            const lits = new Set<Expression[]>();
            collect(e.args[1]!, lits);
            lits.forEach(check);
          }
          break;
        case 'binary_expr':
          expr(e.left);
          expr(e.right);
          break;
        case 'unary_expr':
        case 'increment_expr':
        case 'decrement_expr':
          expr(e.operand);
          break;
        case 'ternary_expr':
          expr(e.condition);
          expr(e.consequent);
          expr(e.alternate);
          break;
        case 'index_access':
          expr(e.object);
          expr(e.index);
          break;
        case 'member_expr':
          expr(e.object);
          break;
        case 'array_literal':
          e.elements.forEach(expr);
          break;
      }
    };
    const stmt = (s: Statement): void => {
      switch (s.kind) {
        case 'variable_decl':
          expr(s.init);
          give(s.name, s.init);
          break;
        case 'assignment':
          expr(s.value);
          if (s.target.kind === 'identifier') give(s.target.name, s.value);
          break;
        case 'if_statement':
          expr(s.condition);
          s.then.forEach(stmt);
          s.else?.forEach(stmt);
          break;
        case 'for_statement':
          s.body.forEach(stmt);
          break;
        case 'return_statement':
          if (s.value) expr(s.value);
          break;
        case 'expression_statement':
          expr(s.expression);
          break;
      }
    };
    method.body.forEach(stmt);
  }
  return out;
}
