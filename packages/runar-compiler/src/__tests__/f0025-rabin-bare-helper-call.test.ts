/**
 * F-0025 — the verifyRabinSig key-provenance rule (F-286) and the key-write
 * rule (N-205) must see a private helper called as a bare `check(...)`.
 *
 * ANF lowering resolves a bare identifier callee that names a private method
 * to that method (`04-anf-lower.ts`, "Direct function call"), exactly like
 * `this.check(...)`. The provenance rule collected call sites only for the
 * `this.` spellings, so a bare site was invisible to it: a helper reached once
 * as `this.check(..., this.pk)` (trusted, so its key parameter was proven
 * trusted) and once as bare `check(..., n)` with `n` a spending-method
 * argument compiled. The spender then picks the modulus (`n = 1`, `sig = 0`
 * passes on chain) and forges any oracle message.
 *
 * What this proves: on the TS reference frontend a bare call site is a call
 * site — the attack shape (mixed this-call + bare spender call), its
 * helper-chain and local-alias variants and the N-205 key-write variant are
 * refused with the shared diagnostics, on the TS surface and (attack shape) on
 * the Java surface, and a helper reached ONLY by bare calls that all pass a
 * property is accepted (it was refused before, because the helper looked
 * uncalled).
 * What it does NOT prove: that the peer tiers agree (each tier has its own
 * F-0025 test; there is no cross-tier conformance fixture for this shape),
 * that the forged spend executes (the forgery itself is the F-286
 * runar-testing test), or anything about the `--ir` path, where both
 * spellings are already the same `method_call` node.
 */
import { describe, it, expect } from 'vitest';
import { compile } from '../index.js';

const MSG =
  'verifyRabinSig public key (4th argument) must be a contract property or a literal; ' +
  'a spender-supplied Rabin modulus lets anyone forge a signature';

function errorsOf(source: string): string[] {
  const r = compile(source, { fileName: 'C.runar.ts' });
  return r.diagnostics.filter((d) => d.severity === 'error').map((d) => d.message);
}

const HELPER = `
  private check(m: ByteString, s: RabinSig, p: ByteString, k: RabinPubKey): boolean {
    return verifyRabinSig(m, s, p, k);
  }`;

function wrap(body: string, extraParams = '', extraMethods = HELPER): string {
  return `
import { SmartContract, assert, ByteString, RabinSig, RabinPubKey, verifyRabinSig } from 'runar-lang';

class C extends SmartContract {
  readonly pk: RabinPubKey;

  constructor(pk: RabinPubKey) {
    super(pk);
    this.pk = pk;
  }

  public settle(msg: ByteString, sig: RabinSig, padding: ByteString${extraParams}) {
${body}
  }
${extraMethods}
}
`;
}

describe('F-0025: a bare private-helper call is a call site for Rabin key provenance', () => {
  describe('refused: the bare site hands the helper a spender-chosen modulus', () => {
    const cases: [string, string][] = [
      [
        'the reported attack: this.check(..., this.pk) plus bare check(..., n)',
        wrap(
          '    assert(this.check(msg, sig, padding, this.pk));\n    assert(check(msg, sig, padding, n));',
          ', n: RabinPubKey',
        ),
      ],
      [
        'bare site first, this-call second',
        wrap(
          '    assert(check(msg, sig, padding, n));\n    assert(this.check(msg, sig, padding, this.pk));',
          ', n: RabinPubKey',
        ),
      ],
      ['only a bare site, fed a parameter', wrap('    assert(check(msg, sig, padding, n));', ', n: RabinPubKey')],
      [
        'bare site fed a local alias of a parameter',
        wrap(
          '    const k = n;\n    assert(this.check(msg, sig, padding, this.pk));\n    assert(check(msg, sig, padding, k));',
          ', n: RabinPubKey',
        ),
      ],
      [
        'bare site inside a helper chain: outer is trusted through this, inner is reached bare with a parameter',
        wrap(
          '    assert(this.check(msg, sig, padding, this.pk));\n    assert(this.outer(msg, sig, padding, n));',
          ', n: RabinPubKey',
          `${HELPER}
  private outer(m: ByteString, s: RabinSig, p: ByteString, k: RabinPubKey): boolean {
    return check(m, s, p, k);
  }`,
        ),
      ],
    ];
    for (const [label, src] of cases) {
      it(label, () => {
        expect(errorsOf(src)).toContain(MSG);
      });
    }
  });

  describe('accepted: every site, bare or not, passes a deployer-fixed modulus', () => {
    const cases: [string, string][] = [
      ['only bare sites, all fed a property', wrap('    assert(check(msg, sig, padding, this.pk));')],
      [
        'this-call and bare call, both fed a property',
        wrap('    assert(this.check(msg, sig, padding, this.pk));\n    assert(check(msg, sig, padding, this.pk));'),
      ],
    ];
    for (const [label, src] of cases) {
      it(label, () => {
        expect(errorsOf(src)).toEqual([]);
      });
    }
  });

  // The Java surface is where a bare helper call is the natural spelling.
  describe('.runar.java surface', () => {
    const java = (body: string, extraParam = '') => `package runar.examples;

import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.ByteString;
import runar.lang.types.RabinPubKey;
import runar.lang.types.RabinSig;

import static runar.lang.Builtins.assertThat;
import static runar.lang.Builtins.verifyRabinSig;

class C extends SmartContract {
    @Readonly RabinPubKey pk;

    C(RabinPubKey pk) {
        super(pk);
        this.pk = pk;
    }

    @Public
    void settle(ByteString msg, RabinSig sig, ByteString padding${extraParam}) {
${body}
    }

    private boolean check(ByteString m, RabinSig s, ByteString p, RabinPubKey k) {
        return verifyRabinSig(m, s, p, k);
    }
}
`;
    const errs = (src: string) =>
      compile(src, { fileName: 'C.runar.java' })
        .diagnostics.filter((d) => d.severity === 'error')
        .map((d) => d.message);

    it('this.check(..., pk) plus bare check(..., n) is refused', () => {
      const src = java(
        '        assertThat(this.check(msg, sig, padding, pk));\n        assertThat(check(msg, sig, padding, n));',
        ', RabinPubKey n',
      );
      expect(errs(src)).toContain(MSG);
    });

    it('bare check(..., pk) compiles', () => {
      expect(errs(java('        assertThat(check(msg, sig, padding, pk));'))).toEqual([]);
    });
  });

  it('N-205: a mutable key property written through a bare helper call from a parameter is refused', () => {
    const src = `
import { StatefulSmartContract, assert, ByteString, RabinSig, RabinPubKey, verifyRabinSig } from 'runar-lang';

class C extends StatefulSmartContract {
  key: RabinPubKey;

  constructor(key: RabinPubKey) {
    super(key);
    this.key = key;
  }

  public settle(msg: ByteString, sig: RabinSig, padding: ByteString) {
    assert(verifyRabinSig(msg, sig, padding, this.key));
  }

  public rotate(n: RabinPubKey) {
    this.setKey(this.key);
    setKey(n);
  }

  private setKey(k: RabinPubKey): void {
    this.key = k;
  }
}
`;
    expect(errorsOf(src)).toContain(
      "verifyRabinSig public key property 'key' may only be assigned a contract property or a literal " +
        'outside the constructor; a spender-supplied Rabin modulus lets anyone forge a signature',
    );
  });
});
