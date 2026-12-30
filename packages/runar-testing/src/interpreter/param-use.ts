import type { ContractNode, Expression, Statement } from 'runar-ir-schema';

/**
 * Does the value of `param` reach nothing but the built-ins `allowed` accepts?
 * Follows locals initialised or assigned from it and private-method parameters.
 * Anything else (a comparison, a concatenation, a ternary arm, a return value,
 * another built-in) answers false. Names are followed without regard to scope,
 * so shadowing can only turn a true into a false.
 */
export function onlyReaches(
  contract: ContractNode,
  methodName: string,
  param: string,
  allowed: (builtin: string) => boolean,
  seen = new Set<string>(),
): boolean {
  const key = `${methodName}/${param}`;
  if (seen.has(key)) return true;
  seen.add(key);
  const method = contract.methods.find((m) => m.name === methodName);
  if (!method) return false;
  const isParam = (e: Expression): boolean => e.kind === 'identifier' && e.name === param;
  const visit = (node: unknown): boolean => {
    if (Array.isArray(node)) return node.every(visit);
    if (typeof node !== 'object' || node === null) return true;
    const s = node as Statement;
    if (s.kind === 'variable_decl' && isParam(s.init)) return onlyReaches(contract, methodName, s.name, allowed, seen);
    if (s.kind === 'assignment' && s.target.kind === 'identifier') {
      return isParam(s.value) ? onlyReaches(contract, methodName, s.target.name, allowed, seen) : visit(s.value);
    }
    const e = node as Expression;
    if (e.kind === 'identifier') return !isParam(e);
    if (e.kind !== 'call_expr') return Object.values(node).every(visit);
    const callee =
      e.callee.kind === 'identifier' ? e.callee.name : e.callee.kind === 'property_access' ? e.callee.property : '';
    const helper = contract.methods.find((m) => m.name === callee && m.visibility === 'private');
    return e.args.every((arg, i) => {
      if (isParam(arg)) {
        if (helper) return onlyReaches(contract, callee, helper.params[i]?.name ?? '', allowed, seen);
        return allowed(callee);
      }
      if (arg.kind === 'array_literal' && !helper && allowed(callee)) return arg.elements.every((x) => isParam(x) || visit(x));
      return visit(arg);
    });
  };
  return visit(method.body);
}
