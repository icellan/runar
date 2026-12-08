/**
 * The WOTS+ hybrid wallet template (src/templates/wots-plus-wallet-template.ts,
 * generated) is a spec wallets use instead of the compiler. Each claim it
 * makes is checked here against something other than the generator:
 * the conformance golden, the seven-SDK sdk-output golden, an independent
 * recomputation of the template hash, and the artifact's ABI.
 */
import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { RunarContract } from '../contract.js';
import { WOTS_PLUS_WALLET_TEMPLATE as T } from '../templates/wots-plus-wallet-template.js';
import type { RunarArtifact } from 'runar-ir-schema';

const repo = (p: string): string => readFileSync(new URL(`../../../../${p}`, import.meta.url), 'utf8');
const artifact = T.artifact as unknown as RunarArtifact;
const hash256 = (hex: string): string =>
  createHash('sha256').update(createHash('sha256').update(Buffer.from(hex, 'hex')).digest()).digest('hex');

/** Fill the template by hand, from the spec alone: replace each 1-byte OP_0 with header || value. */
function fill(pkh: string, wotsHash: string): string {
  const s = T.artifact.script;
  const [a, b] = T.lockingScript.slots;
  const at = (o: number): number => o * 2;
  return s.slice(0, at(a.templateByteOffset)) + '14' + pkh +
    s.slice(at(a.templateByteOffset) + 2, at(b.templateByteOffset)) + '20' + wotsHash +
    s.slice(at(b.templateByteOffset) + 2);
}

describe('WOTS+ wallet template', () => {
  it('embeds exactly the conformance golden script', () => {
    expect(T.artifact.script).toBe(repo('conformance/tests/post-quantum-wots-plus/expected-script.hex').trim());
    expect(T.lockingScript.templateByteLength).toBe(T.artifact.script.length / 2);
  });

  it('filled by hand, equals the seven-SDK sdk-output golden and RunarContract', () => {
    const input = JSON.parse(repo('conformance/sdk-output/tests/post-quantum-wots-plus/input.json')) as {
      constructorArgs: { value: string }[];
    };
    const [pkh, h] = input.constructorArgs.map((c) => c.value) as [string, string];
    const manual = fill(pkh, h);
    expect(manual).toBe(repo('conformance/sdk-output/tests/post-quantum-wots-plus/expected-locking.hex').trim());
    expect(new RunarContract(artifact, [pkh, h]).getLockingScript()).toBe(manual);
    expect(manual.length / 2).toBe(T.lockingScript.deployedByteLength);
  });

  it('templateHash is hash256 of the deployed script with both slot values excised', () => {
    const deployed = fill('ab'.repeat(20), 'cd'.repeat(32));
    // Value bytes start one header byte after each placeholder offset; the
    // second offset shifts by the first slot's 20-byte growth.
    const v1 = (T.lockingScript.slots[0].templateByteOffset + 1) * 2;
    const v2 = (T.lockingScript.slots[1].templateByteOffset + 1 + 20) * 2;
    const excised = deployed.slice(0, v1) + deployed.slice(v1 + 40, v2) + deployed.slice(v2 + 64);
    expect(hash256(excised)).toBe(T.lockingScript.templateHash.value);
    // The same for any slot values.
    const other = fill('11'.repeat(20), '22'.repeat(32));
    expect(hash256(other.slice(0, v1) + other.slice(v1 + 40, v2) + other.slice(v2 + 64))).toBe(T.lockingScript.templateHash.value);
  });

  it('unlocking push order is the spend method ABI order', () => {
    const spend = T.artifact.abi.methods.find((m) => m.name === 'spend')!;
    expect(T.unlockingScript.pushes.map((p) => p.arg)).toEqual(spend.params.map((p) => p.name));
    expect(T.artifact.abi.constructor.params.map((p) => [p.name, p.type])).toEqual([
      ['ecdsaPubKeyHash', 'Addr'],
      ['wotsPubKeyHash', 'Sha256'],
    ]);
  });
});
