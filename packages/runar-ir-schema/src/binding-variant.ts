import type { ANFBinding, ANFMethod, ANFProgram } from './anf-ir.js';

/**
 * F-0901: the artifact's `abi.methods[].bindingVariant`, computed from the
 * final ANF. Identical in all seven compilers: `'all'` when `method` is public
 * and a `check_preimage` in it, or in a private helper it calls, has that
 * variant. Such a check fails at nVersion 1, so the SDKs build version 2.
 */
export function abiBindingVariant(anf: ANFProgram, method: ANFMethod): 'all' | undefined {
  const seen = new Set<string>();
  const usesAll = (body: ANFBinding[]): boolean => body.some(({ value: v }) => {
    if (v.kind === 'check_preimage') return v.bindingVariant === 'all';
    if (v.kind === 'if') return usesAll(v.then) || usesAll(v.else);
    if (v.kind === 'loop') return usesAll(v.body);
    if (v.kind !== 'method_call' || seen.has(v.method)) return false;
    seen.add(v.method);
    const helper = anf.methods.find((m) => m.name === v.method && !m.isPublic);
    return helper !== undefined && usesAll(helper.body);
  });
  return method.isPublic && usesAll(method.body) ? 'all' : undefined;
}
