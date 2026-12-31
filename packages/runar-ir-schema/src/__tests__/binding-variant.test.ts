import { describe, it, expect } from 'vitest';
import { abiBindingVariant } from '../binding-variant.js';
import type { ANFMethod, ANFProgram } from '../anf-ir.js';

/**
 * F-0901: a missed `all` makes an SDK build an nVersion 1 transaction, which
 * the compiled script refuses. The types and the IR loader require both arms of
 * an `if`, but the function is exported, so an absent arm must not end the scan.
 */
const check = { name: 't0', value: { kind: 'check_preimage', preimage: 'p', bindingVariant: 'all' } };
const variantOf = (...body: unknown[]) => {
  const method = { name: 'm', params: [], body, isPublic: true } as unknown as ANFMethod;
  return abiBindingVariant({ contractName: 'C', properties: [], methods: [method] } as unknown as ANFProgram, method);
};

describe('abiBindingVariant with an absent if arm', () => {
  it('still finds the check in the other arm and after the if', () => {
    expect(variantOf({ name: 'i', value: { kind: 'if', cond: 'c', then: [check] } })).toBe('all');
    expect(variantOf({ name: 'i', value: { kind: 'if', cond: 'c', else: [check] } })).toBe('all');
    expect(variantOf({ name: 'i', value: { kind: 'if', cond: 'c', then: [] } }, check)).toBe('all');
  });
  it('reports nothing when there is no check', () => {
    expect(variantOf({ name: 'i', value: { kind: 'if', cond: 'c', then: [] } })).toBeUndefined();
  });
});
