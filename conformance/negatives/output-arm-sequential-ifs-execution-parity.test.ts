import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PrivateKey } from '@bsv/sdk';
import { compile } from 'runar-compiler';
import { LocalSigner, MockProvider, RunarContract } from 'runar-sdk';
import { Tier, buildSourceTiers, compileHex } from './tier-harness.js';
import { isCiEnv } from '../env.js';

/**
 * Two conditionals in a row that reassign the same local, inside an arm that
 * ends in `addOutput`.
 *
 * Each of the two leaves its own slot of the local, so the arm held more copies
 * of it than there were before the outer conditional, while the other arm had
 * consumed the only one. Both arms must end with the same inherited slots. The
 * lowering dropped one copy per slot the other arm had lost and then refused its
 * own result, in all seven tiers: "Internal codegen error: the conditional's
 * arms inherit different parent slots". It now drops every copy the other arm
 * does not have, and the shapes compile.
 *
 * What this proves, in both folding modes: every available tier compiles the
 * contract to the bytes of the TypeScript tier; and for that script, deployed
 * and called through the SDK for every branch direction, `@bsv/sdk`'s `Spend`
 * behind `MockProvider` broadcast validation accepts the output with the state
 * derived by hand from the source and refuses one with another `n` or `m`.
 *
 * What it does NOT prove: any other shape. Conditionals in output arms are still
 * refused in several forms, some with an internal placeholder error.
 */

const SOURCE = `import { StatefulSmartContract, assert } from 'runar-lang';
class OutputArmIfs extends StatefulSmartContract {
  n: bigint;
  m: bigint;
  constructor(n: bigint, m: bigint) { super(n, m); this.n = n; this.m = m; }

  public square(a: bigint, e: boolean, f: boolean, g: boolean) {
    let x: bigint = a;
    let y: bigint = 1n;
    if (g) {
      if (e) { x = x * x; }
      if (f) { x = y + 2n; }
      this.addOutput(1000n, x, x);
    } else {
      y = x + 5n;
      this.addOutput(1000n, x, this.m);
    }
  }

  public mirrored(a: bigint, e: boolean, f: boolean, g: boolean) {
    let x: bigint = a;
    let y: bigint = 1n;
    if (g) {
      this.addOutput(1000n, x, y);
    } else {
      if (e) { x = y * 2n; x = y + x; }
      if (f) { x = x + 5n; y = x * 5n; }
      this.addOutput(1000n, y, y);
    }
  }

  public elseArms(a: bigint, e: boolean, f: boolean, g: boolean) {
    let x: bigint = a;
    let y: bigint = 1n;
    if (g) {
      if (f) { y = x + 5n; x = y + 5n; } else { x = y + 2n; }
      if (f) { y = x * y; }
      this.addOutput(1000n, x, y);
    } else {
      x = y * 5n;
      this.addOutput(1000n, this.n, y);
    }
  }

  public readAfter(a: bigint, e: boolean, f: boolean, g: boolean) {
    let x: bigint = a;
    let y: bigint = 1n;
    if (g) {
      if (f) { y = x + 2n; x = x * y; }
      if (e) { x = y + x; x = y + 5n; }
      this.addOutput(1000n, x, x);
    } else {
      this.addOutput(1000n, y, x);
    }
    assert(a >= 0n);
  }
}
`;

interface State { n: bigint; m: bigint }

/** The state after a call with n = 7, m = 9, derived by hand from the source. */
const WANT: Record<string, (a: bigint, e: boolean, f: boolean, g: boolean) => State> = {
  square: (a, e, f, g) => {
    const x = f ? 3n : e ? a * a : a;
    return g ? { n: x, m: x } : { n: a, m: 9n };
  },
  mirrored: (a, e, f, g) => {
    const y = f ? ((e ? 3n : a) + 5n) * 5n : 1n;
    return g ? { n: a, m: 1n } : { n: y, m: y };
  },
  elseArms: (a, _e, f, g) => {
    if (!g) return { n: 7n, m: 1n };
    return f ? { n: a + 10n, m: (a + 10n) * (a + 5n) } : { n: 3n, m: 1n };
  },
  readAfter: (a, e, f, g) => {
    if (!g) return { n: 1n, m: a };
    const y = f ? a + 2n : 1n;
    const x = e ? y + 5n : f ? a * y : a;
    return { n: x, m: x };
  },
};

const FILE = 'OutputArmIfs.runar.ts';
const PRIV = PrivateKey.fromString('b1'.repeat(32), 16);
const PKH = PRIV.toPublicKey().toHash('hex') as string;

function compiled(disableConstantFolding: boolean) {
  const r = compile(SOURCE, { fileName: FILE, disableConstantFolding });
  if (!r.success || !r.artifact || !r.scriptHex) {
    throw new Error(`compile failed: ${r.diagnostics.map((d) => d.message).join('; ')}`);
  }
  return { hex: r.scriptHex, artifact: r.artifact };
}

/** Deploy with (7, 9) and call `method` with one 1000-satoshi output holding `state`. */
async function spend(artifact: unknown, method: string, args: unknown[], state: State): Promise<void> {
  const signer = new LocalSigner(PRIV.toString());
  const provider = new MockProvider();
  provider.enableBroadcastValidation();
  provider.addUtxo(await signer.getAddress(), {
    txid: 'ee'.repeat(32),
    outputIndex: 0,
    satoshis: 1_000_000,
    script: '76a914' + PKH + '88ac',
  });
  const c = new RunarContract(artifact as never, [7n, 9n]);
  c.connect(provider, signer);
  await c.deploy({ satoshis: 1000 });
  await c.call(method, args, { outputs: [{ satoshis: 1000, state: { ...state } }] });
}

const TIERS = buildSourceTiers().filter((t) => t.cmd !== null);
const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });

let dir = '';
let file = '';
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'output-arm-ifs-'));
  file = join(dir, FILE);
  writeFileSync(file, SOURCE);
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

describe('conditionals in a row inside an arm that ends in addOutput', () => {
  it('the TS reference and at least one other tier are available (all seven in CI)', () => {
    expect(TIERS.find((t) => t.id === 'ts')).toBeDefined();
    expect(TIERS.length).toBeGreaterThanOrEqual(2);
    if (isCiEnv(process.env)) expect(TIERS.length).toBe(7);
  });

  for (const [label, off] of [['fold OFF', true], ['fold ON', false]] as const) {
    for (const tier of TIERS) {
      it(`${tier.id} compiles it to the bytes executed below (${label})`, () => {
        expect(compileHex(off ? foldOff(tier) : tier, file)).toBe(compiled(off).hex);
      }, 240_000);
    }

    for (const [method, want] of Object.entries(WANT)) {
      it(`${method}: every branch direction commits the state of the source, and no other (${label})`, async () => {
        const { artifact } = compiled(off);
        for (let bits = 0; bits < 8; bits++) {
          const args = [4n, (bits & 1) !== 0, (bits & 2) !== 0, (bits & 4) !== 0] as const;
          const s = want(...args);
          const at = `${method}(${args.join(', ')})`;
          await expect(spend(artifact, method, [...args], s), at).resolves.toBeUndefined();
          for (const wrong of [{ ...s, n: s.n + 1n }, { ...s, m: s.m + 1n }]) {
            await expect(spend(artifact, method, [...args], wrong), at).rejects.toThrow(/Script evaluation error/);
          }
        }
      }, 120_000);
    }
  }
});
