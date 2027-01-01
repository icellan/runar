/**
 * F-1763: the fuzzer renders its IR to the Solidity-like and Move-style formats
 * too, so those two frontends are differentially compiled like the other seven.
 * The oracle is the TypeScript rendering of the same IR.
 */
import { describe, it, expect } from 'vitest';
import fc from 'fast-check';
import { compile } from 'runar-compiler';
import { RENDERERS, FORMAT_EXTENSIONS, type RenderFormat } from '../fuzzer/renderers.js';
import type { GeneratedContract } from '../fuzzer/contract-ir.js';
import {
  arbGeneratedContract,
  arbGeneratedStatefulContract,
  withExtraKinds,
} from '../fuzzer/generator.js';

function scriptHex(ir: GeneratedContract, format: RenderFormat): string {
  const source = RENDERERS[format](ir);
  const r = compile(source, { fileName: `${ir.name}${FORMAT_EXTENSIONS[format]}` });
  const errors = r.diagnostics.filter((d) => d.severity === 'error').map((d) => d.message);
  expect(errors, source).toEqual([]);
  return r.scriptHex!;
}

describe.each(['sol', 'move'] as const)('F-1763 %s renderer', (format) => {
  it.each([
    ['stateless', arbGeneratedContract],
    ['stateful', arbGeneratedStatefulContract],
    ['stateless with the extra statement kinds', withExtraKinds(arbGeneratedContract)],
    ['stateful with the extra statement kinds', withExtraKinds(arbGeneratedStatefulContract)],
  ] as const)('compiles %s contracts to the TypeScript script', (_label, arb) => {
    for (const ir of fc.sample(arb, { numRuns: 25, seed: 1763 })) {
      expect(scriptHex(ir, format), RENDERERS[format](ir)).toBe(scriptHex(ir, 'ts'));
    }
  }, 120_000);
});
