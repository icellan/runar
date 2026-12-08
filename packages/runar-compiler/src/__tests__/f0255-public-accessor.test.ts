import { describe, it, expect } from 'vitest';
import { parse } from '../passes/01-parse.js';
import { publicAccessorMessage } from '../errors.js';

/**
 * F-0255 — a `public` get/set accessor on `.runar.ts` is refused.
 *
 * ts-morph's `getMethods()` returns no accessors, so this tier always ignored
 * them, while Go and Rust took them for methods (a `public get` became an
 * OP_TRUE spending arm). All seven tiers now ignore accessors. A `public` one
 * is refused instead of ignored: its author means a spending path, and a
 * silent drop of a spending path is the harm F-0193 is about.
 *
 * Proves: a `public get` / `public set` is refused with the shared text, and a
 * non-public accessor is still ignored, leaving the methods around it.
 * Does not prove: the other tiers (conformance/negatives/
 * f0193-ts-class-member-skip-parity.test.ts drives all seven).
 */

const src = (extra: string) => `import { SmartContract, assert, checkSig } from 'runar-lang';
import type { PubKey, Sig } from 'runar-lang';
export class Escrow extends SmartContract {
  readonly a: PubKey;
  readonly b: PubKey;
  constructor(a: PubKey, b: PubKey) { super(a, b); this.a = a; this.b = b; }
  public release(sig: Sig) { assert(checkSig(sig, this.a)); }
${extra}  public refund(sig: Sig) { assert(checkSig(sig, this.b)); }
}
`;

describe('F-0255: .runar.ts accessors', () => {
  for (const extra of ['  public get open() { assert(true); }\n', '  public set open(v: bigint) { assert(v > 0n); }\n']) {
    it(`refuses ${extra.trim()}`, () => {
      const msgs = parse(src(extra), 'Escrow.runar.ts').errors.map((e) => e.message);
      expect(msgs).toContain(publicAccessorMessage('open'));
    });
  }

  for (const extra of ['  get open(): bigint { return 1n; }\n', '  private set open(v: bigint) { }\n']) {
    it(`ignores ${extra.trim()}`, () => {
      const r = parse(src(extra), 'Escrow.runar.ts');
      expect(r.errors.filter((e) => e.severity === 'error')).toEqual([]);
      expect(r.contract!.methods.map((m) => `${m.name}:${m.visibility}`)).toEqual(['release:public', 'refund:public']);
    });
  }
});
