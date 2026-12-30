// #320: pack(n) is the MINIMAL script-number encoding (OP_BIN2NUM OP_SIZE OP_NUM2BIN)
// and unpack is OP_BIN2NUM. Expected bytes are hand-written; the compiled script is
// run against the same ones in conformance/negatives/i320-pack-minimal-encoding-parity.test.ts.
// The `<<` case hands pack a NON-minimal stack value (2 << 8 leaves [0x00]), which
// OP_BIN2NUM accepts, so the interpreter's minimal-operand gate must not refuse it.
import { describe, it, expect } from 'vitest';
import { pack, unpack } from 'runar-lang/runtime';
import { computeNewState } from '../anf-interpreter.js';

type Anf = Parameters<typeof computeNewState>[0];

const anf = (param: string, prop: string, body: unknown[]): Anf => ({
  contractName: 'Pack320',
  properties: [{ name: 'r', type: prop, readonly: false }],
  methods: [{ name: 'm', isPublic: true, params: [{ name: 'a', type: param }, { name: 'b', type: 'bigint' }], body }],
}) as unknown as Anf;
const load = (name: string, p: string) => ({ name, value: { kind: 'load_param', name: p } });
const store = { name: 'u', value: { kind: 'update_prop', name: 'r', value: 'v' } };
const call = (func: string, arg: string) => ({ name: 'v', value: { kind: 'call', func, args: [arg] } });

const VECTORS: [bigint, string][] = [
  [0n, ''],
  [5n, '05'],
  [-1n, '81'],
  [127n, '7f'],
  [128n, '8000'],
  [-127n, 'ff'],
  [-128n, '8080'],
  [255n, 'ff00'],
  [256n, '0001'],
  [-32768n, '008080'],
  [1n << 64n, '000000000000000001'],
];

describe('#320 pack / unpack', () => {
  it.each(VECTORS)('pack(%s) is %j, and unpack inverts it', (n, hex) => {
    expect(pack(n)).toBe(hex);
    expect(unpack(pack(n))).toBe(n);
    expect(computeNewState(anf('bigint', 'ByteString', [load('x', 'a'), call('pack', 'x'), store]), 'm', { r: 'aa' }, { a: n, b: 0n }).r).toBe(hex);
    expect(computeNewState(anf('ByteString', 'bigint', [load('x', 'a'), call('unpack', 'x'), store]), 'm', { r: 99n }, { a: hex, b: 0n }).r).toBe(n);
  });

  it('packs a non-minimal shift result instead of refusing it', () => {
    const body = [load('x', 'a'), load('y', 'b'), { name: 's', value: { kind: 'bin_op', op: '<<', left: 'x', right: 'y' } }, call('pack', 's'), store];
    expect(computeNewState(anf('bigint', 'ByteString', body), 'm', { r: 'aa' }, { a: 2n, b: 8n }).r).toBe('');
  });
});
