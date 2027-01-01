import type { ANFBinding, ANFMethod, ANFProgram } from './anf-ir.js';

/**
 * F-0901: the artifact's `abi.methods[].bindingVariant`, computed from the
 * final ANF. Identical in all seven compilers: `'all'` when `method` is public
 * and a `check_preimage` in it, or in a private helper it calls, has that
 * variant. Such a check fails at nVersion 1, so the SDKs build version 2.
 */
export function abiBindingVariant(anf: ANFProgram, method: ANFMethod): 'all' | undefined {
  if (!method.isPublic) return undefined;
  const seen = new Set<string>();
  // N-264: nesting adds up across the helpers, so keep a work list instead of recursing.
  const pending: ANFBinding[][] = [method.body];
  while (pending.length > 0) {
    // An absent `if` arm must not end the scan: a missed check is the unsafe answer.
    for (const { value: v } of pending.pop() ?? []) {
      if (v.kind === 'check_preimage' && v.bindingVariant === 'all') return 'all';
      if (v.kind === 'if') pending.push(v.then, v.else);
      if (v.kind === 'loop') pending.push(v.body);
      if (v.kind !== 'method_call' || seen.has(v.method)) continue;
      seen.add(v.method);
      const helper = anf.methods.find((m) => m.name === v.method && !m.isPublic);
      if (helper !== undefined) pending.push(helper.body);
    }
  }
  return undefined;
}
