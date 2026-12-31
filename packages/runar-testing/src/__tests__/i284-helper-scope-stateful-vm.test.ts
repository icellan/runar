import { describe, it, expect } from 'vitest';
import { compile } from 'runar-compiler';
import { RunarContract, MockProvider, LocalSigner } from 'runar-sdk';
import { PrivateKey } from '@bsv/sdk';
import type { RunarArtifact } from 'runar-ir-schema';

/**
 * #284: an inlined private helper's scope is closed at the call's end — every
 * slot the helper created is renamed out of reach, except its return value and
 * the MUTABLE PROPERTIES it updated, which the caller (and the state
 * continuation) read by name afterwards. These shapes pin that exception by
 * EXECUTION: dropping it leaves the byte-level tests green but makes S3/S5
 * unspendable and S6 accept a wrong continuation. Each call is checked against
 * the real `Spend` interpreter behind MockProvider broadcast validation: the
 * source's state is accepted and a wrong `count` or `tot` is rejected.
 */

const PRIV = PrivateKey.fromString('b1'.repeat(32), 16);
const PKH = PRIV.toPublicKey().toHash('hex') as string;

function source(helper: string, body: string): string {
  return `import { StatefulSmartContract, assert } from 'runar-lang';
class F extends StatefulSmartContract {
  count: bigint;
  tot: bigint;
  constructor(count: bigint, tot: bigint) { super(count, tot); this.count = count; this.tot = tot; }
  ${helper}
  public v(n: bigint) { ${body} }
}
`;
}

async function accepts(
  artifact: RunarArtifact,
  n: bigint,
  state: { count: bigint; tot: bigint },
): Promise<boolean> {
  const signer = new LocalSigner(PRIV.toString());
  const provider = new MockProvider();
  provider.enableBroadcastValidation();
  provider.addUtxo(await signer.getAddress(), {
    txid: 'ee'.repeat(32),
    outputIndex: 0,
    satoshis: 1_000_000,
    script: '76a914' + PKH + '88ac',
  });
  const contract = new RunarContract(artifact, [5n, 0n]);
  contract.connect(provider, signer);
  await contract.deploy({ satoshis: 1000 });
  try {
    await contract.call('v', [n], { satoshis: 60_000, newState: state });
    return true;
  } catch {
    return false;
  }
}

const UPDATES_COUNT = `private f(a: bigint): bigint { let x: bigint = a; x = x + 1n; this.count = this.count + x; return x * 2n; }`;

const CASES: Record<string, { helper: string; body: string; ev: (n: bigint) => { count: bigint; tot: bigint } }> = {
  // Unspendable on main: the helper's dead `x` shadows the caller's `x`.
  helperUpdatesCount: {
    helper: UPDATES_COUNT,
    body: `let x: bigint = n + 3n; const r: bigint = this.f(n); x = x + r; this.tot = x + this.count;`,
    ev: (n) => ({ count: 5n + n + 1n, tot: n + 3n + (n + 1n) * 2n + 5n + n + 1n }),
  },
  helperUpdatesCountInArm: {
    helper: UPDATES_COUNT,
    body: `let x: bigint = n + 3n; if (n > 2n) { const r: bigint = this.f(n); x = x + r; } this.tot = x + this.count;`,
    ev: (n) => (n > 2n
      ? { count: 5n + n + 1n, tot: n + 3n + (n + 1n) * 2n + 5n + n + 1n }
      : { count: 5n, tot: n + 3n + 5n }),
  },
  helperUpdatesCountTwice: {
    helper: `private f(a: bigint): bigint { this.count = this.count + a; this.count = this.count * 2n; return a; }`,
    body: `const r: bigint = this.f(n); this.tot = r + this.count;`,
    ev: (n) => ({ count: (5n + n) * 2n, tot: n + (5n + n) * 2n }),
  },
  // A helper PARAMETER named like the property it updates.
  helperParamNamedLikeUpdatedProperty: {
    helper: `private f(count: bigint): bigint { this.count = this.count + count; return count; }`,
    body: `const r: bigint = this.f(n); this.tot = r + this.count;`,
    ev: (n) => ({ count: 5n + n, tot: n + 5n + n }),
  },
};

describe('#284: a helper that updates a mutable property keeps it readable after the call', () => {
  for (const [shape, { helper, body, ev }] of Object.entries(CASES)) {
    it(`${shape}: the source's state spends, a wrong count or tot does not`, async () => {
      for (const disableConstantFolding of [true, false]) {
        const r = compile(source(helper, body), { fileName: 'F.runar.ts', disableConstantFolding });
        expect(r.success, r.diagnostics.map((d) => d.message).join('; ')).toBe(true);
        const artifact = r.artifact as RunarArtifact;
        for (const n of [0n, 3n, 7n]) {
          const e = ev(n);
          const tag = `${shape} n=${n} fold=${!disableConstantFolding}`;
          expect(await accepts(artifact, n, e), `${tag} correct state`).toBe(true);
          for (const wrong of [{ ...e, count: e.count + 1n }, { ...e, tot: e.tot + 1n }, { ...e, tot: e.tot - 1n }]) {
            expect(await accepts(artifact, n, wrong), `${tag} wrong ${JSON.stringify(wrong, (_k, v) => (typeof v === 'bigint' ? String(v) : v))}`).toBe(false);
          }
        }
      }
    }, 120_000);
  }
});
