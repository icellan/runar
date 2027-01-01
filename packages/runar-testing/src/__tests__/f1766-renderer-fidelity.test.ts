/**
 * F-1766: every native renderer must spell the SAME contract as the TypeScript
 * one. A renderer that drops a property initializer, or guesses a leaf's type,
 * hands that tier a different (or unparseable) program, and the differential
 * fuzzer then reports its own bug as a compiler divergence.
 */
import { describe, it, expect } from 'vitest';
import { compile } from 'runar-compiler';
import { RENDERERS, FORMAT_EXTENSIONS, type RenderFormat } from '../fuzzer/renderers.js';
import type { Expr, GeneratedContract, Stmt } from '../fuzzer/contract-ir.js';

const num = (value: bigint): Expr => ({ kind: 'bigint_literal', value });
const flag = (value: boolean): Expr => ({ kind: 'bool_literal', value });
const bytes = (hex: string): Expr => ({ kind: 'bytestring_literal', hex });
const v = (name: string): Expr => ({ kind: 'var_ref', name });
const p = (name: string): Expr => ({ kind: 'property_ref', name });
const bin = (op: '+' | '===' | '!==' | '&&' | '>', left: Expr, right: Expr): Expr => ({ kind: 'binary', op, left, right });
const pick = (condition: Expr, consequent: Expr, alternate: Expr): Expr => ({ kind: 'ternary', condition, consequent, alternate });
const check = (condition: Expr): Stmt => ({ kind: 'assert', condition });

const initializers: GeneratedContract = {
  name: 'Initialized',
  parentClass: 'StatefulSmartContract',
  properties: [
    { name: 'count', type: 'bigint', readonly: false, initializer: num(7n) },
    { name: 'maxCount', type: 'bigint', readonly: true },
    { name: 'isActive', type: 'boolean', readonly: true, initializer: flag(true) },
    { name: 'magic', type: 'ByteString', readonly: true, initializer: bytes('beef') },
  ],
  methods: [
    {
      name: 'bump',
      visibility: 'public',
      mutatesState: true,
      params: [{ name: 'amount', type: 'bigint' }, { name: 'tag', type: 'ByteString' }],
      body: [
        check(p('isActive')),
        check(bin('===', v('tag'), p('magic'))),
        { kind: 'assign', target: 'count', isProperty: true, value: bin('+', p('count'), v('amount')) },
        check(bin('>', p('maxCount'), p('count'))),
      ],
    },
  ],
};

const typedLeaves: GeneratedContract = {
  name: 'TypedLeaves',
  parentClass: 'SmartContract',
  properties: [
    { name: 'wanted', type: 'boolean', readonly: true },
    { name: 'left', type: 'ByteString', readonly: true },
    { name: 'right', type: 'ByteString', readonly: true },
  ],
  methods: [
    {
      name: 'run',
      visibility: 'public',
      mutatesState: false,
      params: [{ name: 'a', type: 'boolean' }, { name: 'n', type: 'bigint' }, { name: 'data', type: 'ByteString' }],
      body: [
        { kind: 'var_decl', name: 'same', type: 'boolean', mutable: false, value: bin('===', v('a'), p('wanted')) },
        check(bin('!==', v('same'), flag(false))),
        check(bin('===', v('data'), p('left'))),
        check(bin('!==', v('data'), p('right'))),
        check(bin('!==', v('data'), bytes('00'))),
        check(bin('>', v('n'), num(0n))),
      ],
    },
  ],
};

const ternaries: GeneratedContract = {
  name: 'Ternaries',
  parentClass: 'SmartContract',
  properties: [{ name: 'wanted', type: 'boolean', readonly: true }],
  methods: [
    {
      name: 'run',
      visibility: 'public',
      mutatesState: false,
      params: [{ name: 'a', type: 'boolean' }, { name: 'n', type: 'bigint' }],
      body: [
        { kind: 'var_decl', name: 'chosen', type: 'boolean', mutable: false, value: pick(bin('>', v('n'), num(0n)), v('a'), p('wanted')) },
        check(v('chosen')),
        { kind: 'var_decl', name: 'picked', type: 'bigint', mutable: false, value: pick(v('a'), v('n'), num(1n)) },
        check(bin('>', v('picked'), num(0n))),
      ],
    },
  ],
};

function build(ir: GeneratedContract, format: RenderFormat) {
  const source = RENDERERS[format](ir);
  const r = compile(source, { fileName: `${ir.name}${FORMAT_EXTENSIONS[format]}` });
  const errors = r.diagnostics.filter((d) => d.severity === 'error').map((d) => d.message);
  expect(errors, source).toEqual([]);
  return {
    scriptHex: r.scriptHex,
    initialValues: r.anf!.properties.map((x) => [x.name, x.initialValue ?? null]),
  };
}

const others = (Object.keys(RENDERERS) as RenderFormat[]).filter((f) => f !== 'ts');

describe.each([
  ['property initializers', initializers],
  ['boolean and ByteString leaves', typedLeaves],
] as const)('F-1766 renderer fidelity: %s', (_label, ir) => {
  it.each(others)('%s compiles to the TypeScript script', (format) => {
    expect(build(ir, format)).toEqual(build(ir, 'ts'));
  });
});

// The Go, Rust, Zig and Move surface syntaxes have no conditional expression their
// Rúnar frontends accept, so those renderers must refuse instead of emitting
// source that cannot parse.
describe('F-1766 renderer fidelity: ternary', () => {
  it.each(['py', 'rb', 'java', 'sol'] as const)('%s compiles to the TypeScript script', (format) => {
    expect(build(ternaries, format)).toEqual(build(ternaries, 'ts'));
  });

  it.each(['go', 'rs', 'zig', 'move'] as const)('%s refuses', (format) => {
    expect(() => RENDERERS[format](ternaries)).toThrow(/ternary/);
  });
});
