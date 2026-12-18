import { describe, it, expect } from 'vitest';
import { parse } from '../passes/01-parse.js';

// F-0738 (CX-BUG-031): the `.runar.ts` type-alias table is consulted for its
// OWN entries only.
//
// Pre-fix `TYPE_ALIASES` was a plain object read with `TYPE_ALIASES[name]`
// and a truthiness test. A type identifier that names a member every object
// inherits (`toString`, `constructor`, `hasOwnProperty`, `__proto__`) found
// that inherited value, and the parser emitted it as the `name` of a
// `primitive_type`: a function or an object where the AST promises a string.
//
// What this proves: for each such identifier, used as a bare type and as a
// type reference with type arguments, the parser never emits a
// `primitive_type` (every emitted type name is a string), and the one real
// alias, `Sha256Digest`, still resolves to `Sha256`.
// What it does not prove: what later passes say about these unknown types
// (they stay `custom_type`, which the validator refuses as before for any
// unknown type name), or the other six tiers, whose alias tables are maps
// (conformance/negatives/f0738-ts-type-alias-own-property-parity.test.ts).

const contract = (type: string) => `import { SmartContract, assert } from 'runar-lang';

export class A extends SmartContract {
  readonly k: ${type};

  constructor(k: ${type}) {
    super(k);
    this.k = k;
  }

  public unlock(x: bigint) {
    assert(x === 1n);
  }
}
`;

function propType(type: string) {
  const r = parse(contract(type), 'A.runar.ts');
  return r.contract?.properties.find((p) => p.name === 'k')?.type;
}

describe('F-0738: inherited object members are not type aliases', () => {
  for (const name of ['toString', 'constructor', 'hasOwnProperty', '__proto__', 'valueOf']) {
    for (const spelled of [name, `${name}<bigint>`]) {
      it(`'${spelled}' is not emitted as a primitive type`, () => {
        const t = propType(spelled);
        expect(t).toBeDefined();
        expect(t!.kind).not.toBe('primitive_type');
        expect(typeof (t as { name?: unknown }).name).toBe('string');
      });
    }
  }

  it('the real alias Sha256Digest still resolves to Sha256 (control)', () => {
    expect(propType('Sha256Digest')).toEqual({ kind: 'primitive_type', name: 'Sha256' });
  });
});
