/**
 * F-1008 round 2: the TypeScript twin of the Go dump tool
 * (examples/end2end-example/ts/dump-compiled.ts) baked `02 || bb*32` as Bob's key
 * and described it as a 33-byte compressed public key. That x has no y on
 * secp256k1, so no private key exists for it.
 *
 * The tool prints through console.log at import time and cannot be run with plain
 * `npx tsx` in a checkout whose dist is stale, so this test imports it under
 * vitest (which aliases runar-compiler to the source) and captures what it prints.
 *
 * Proves: both public keys the tool bakes decode as compressed secp256k1 points
 * (the check is shown to reject the old placeholder), both appear in the ASM the
 * tool prints, and the old placeholder is no longer printed.
 * Does not prove: that the reader holds private keys (they are the repo test keys).
 */
import { describe, it, expect, vi } from 'vitest';
import { ALICE, BOB } from 'runar-testing';

const P = BigInt('0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F');
function onCurve(hex: string): boolean {
  if (!/^0[23][0-9a-f]{64}$/.test(hex)) return false;
  const x = BigInt('0x' + hex.slice(2));
  if (x >= P) return false;
  const pow = (b: bigint, e: bigint) => {
    let r = 1n;
    for (b %= P; e > 0n; e >>= 1n, b = (b * b) % P) if (e & 1n) r = (r * b) % P;
    return r;
  };
  const rhs = (pow(x, 3n) + 7n) % P;
  return rhs === 0n || pow(rhs, (P - 1n) / 2n) === 1n;
}

async function captureDump(): Promise<string> {
  const lines: string[] = [];
  const spy = vi.spyOn(console, 'log').mockImplementation((...a: unknown[]) => {
    lines.push(a.map(String).join(' '));
  });
  try {
    await import('../examples/end2end-example/ts/dump-compiled.ts');
  } finally {
    spy.mockRestore();
  }
  return lines.join('\n');
}

describe('F-1008 round 2: TypeScript dump-compiled bakes valid compressed public keys', () => {
  it('both baked keys are on the curve, are in the printed ASM, and the bb placeholder is gone', async () => {
    expect(onCurve('02' + 'bb'.repeat(32))).toBe(false); // the old placeholder: proves the oracle bites
    expect(onCurve('0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798')).toBe(true);
    const out = await captureDump();
    const i = out.indexOf('  4. BITCOIN SCRIPT ASM');
    const j = out.indexOf('  5. BITCOIN SCRIPT HEX');
    expect(i).toBeGreaterThanOrEqual(0);
    const asm = out.slice(i, j);
    for (const [name, k] of [['alice', ALICE.pubKey], ['bob', BOB.pubKey]] as const) {
      expect(onCurve(k), `${name} key decodes`).toBe(true);
      expect(asm, `${name} key is in the ASM`).toContain(`<${k}>`);
    }
    expect(out).not.toMatch(/02bbbb/);
    expect(out).not.toMatch(/02aaaa/);
  });
});
