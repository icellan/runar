/**
 * F-0052 shared fixture: the has-state twin source and the derivation of its
 * zero-mutable `--ir` program. Used by
 * `packages/runar-testing/src/__tests__/f0052-zero-mutable-continuation-spend.test.ts`
 * (execution) and `conformance/negatives/f0052-zero-mutable-continuation-parity.test.ts`
 * (seven-tier bytes). Type-only imports, so both packages can load it.
 */
import type { ANFBinding, ANFProgram } from 'runar-compiler';

export const F52_TWIN_SOURCE = `import { StatefulSmartContract, assert } from 'runar-lang';

class F52Twin extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  public step(x: bigint) {
    assert(x == 1n);
    this.count = this.count + 0n;
  }
}
`;

/** Names a binding value reads (enough for the kinds this program contains). */
function refsOf(b: ANFBinding): string[] {
  const v = b.value as unknown as Record<string, unknown>;
  const out: string[] = [];
  for (const k of ['left', 'right', 'operand', 'value', 'preimage', 'cond', 'object']) {
    if (typeof v[k] === 'string') out.push(v[k] as string);
  }
  if (Array.isArray(v.args)) out.push(...(v.args as string[]));
  return out;
}

const PURE = new Set(['load_const', 'load_prop', 'bin_op', 'unary_op']);

const OUTPOINT_FIELD = '_spentOutpointHash';

/**
 * The twin with `count` readonly and without the hidden `_spentOutpointHash`
 * field: drop the state write and the
 * deserialization, then the pure bindings nothing reads any more.
 * `hash` swaps `computeStateOutput(pre, state, newAmount)` + `hash256` for
 * `computeStateOutputHash(pre, state)`.
 */
export function zeroMutableIr(anf: ANFProgram, hash: boolean): ANFProgram {
  const p = structuredClone(anf);
  p.properties = p.properties.filter((x) => x.name !== OUTPOINT_FIELD);
  for (const prop of p.properties) prop.readonly = true;
  const m = p.methods.find((x) => x.name === 'step')!;
  // sha256(extractOutpoint(txPreimage)) feeds only the field's write.
  const at = m.body.findIndex((b) => b.value.kind === 'update_prop' && b.value.name === OUTPOINT_FIELD);
  m.body.splice(at - 3, 4);
  let body = m.body.filter((b) => b.value.kind !== 'update_prop' && b.value.kind !== 'deserialize_state');
  if (hash) {
    const cso = body.find((b) => b.value.kind === 'call' && b.value.func === 'computeStateOutput')!;
    const h = body.find((b) => b.value.kind === 'call' && b.value.func === 'hash256' && b.value.args[0] === cso.name)!;
    const v = cso.value as { func: string; args: string[] };
    v.func = 'computeStateOutputHash';
    v.args = v.args.slice(0, 2);
    body = body.filter((b) => b !== h).map((b) =>
      JSON.parse(JSON.stringify(b, (_k, x) => (x === h.name ? cso.name : typeof x === 'bigint' ? `__big${x}` : x)),
        (_k, x) => (typeof x === 'string' && x.startsWith('__big') ? BigInt(x.slice(5)) : x)));
  }
  for (;;) {
    const used = new Set(body.flatMap(refsOf));
    const next = body.filter((b) => !PURE.has(b.value.kind) || used.has(b.name));
    if (next.length === body.length) break;
    body = next;
  }
  m.body = body;
  return p;
}

