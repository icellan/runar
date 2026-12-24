/**
 * F-0158: the committed multi-contract call vector (`vectors.json`) is
 * (a) what `assembleMultiContractCall` builds today, byte for byte, and
 * (b) consensus-valid: every input of every variant is accepted by @bsv/sdk
 * Spend (real ECDSA, real BIP-143, clean stack), and the pre-F-0158 shape
 * (a trailing preimage push on the stateless P2PKH input) is rejected.
 *
 * multi-contract.ts is TS-only, so the oracle is the script engine, not a
 * peer SDK. The Spend replay runs on the COMMITTED bytes with @bsv/sdk
 * directly, not through the module's own dryRunMultiContractInput.
 *
 * Does not prove: anything about a node broadcast, or any other tier.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { Transaction, UnlockingScript } from '@bsv/sdk';
import { encodePushData } from '../../packages/runar-sdk/src/contract.js';
import { buildContractUnlockSkeleton } from '../../packages/runar-sdk/src/multi-contract.js';
import { buildInputs, buildVector, spendInput, VECTOR_PATH, type Vector } from './generate.js';

const vector: Vector = JSON.parse(readFileSync(VECTOR_PATH, 'utf8'));

describe('F-0158 sdk-multi-contract vector — stateful + stateless P2PKH + stateless covenant', () => {
  it('matches a fresh assembleMultiContractCall derivation byte for byte', async () => {
    const fresh = JSON.parse(JSON.stringify(await buildVector())) as Vector;
    for (const [i, v] of vector.variants.entries()) {
      const f = fresh.variants[i]!;
      expect(f.name).toBe(v.name);
      expect(f.unlockingScripts, `${v.name} unlocking scripts`).toEqual(v.unlockingScripts);
      expect(f.preimages, `${v.name} preimages`).toEqual(v.preimages);
      expect(f.txHex, `${v.name} txHex`).toBe(v.txHex);
    }
    expect(fresh).toEqual(vector);
  });

  it('carries both variants over the same three inputs', () => {
    expect(vector.variants.map((v) => v.name)).toEqual(['null-preimage', 'concrete-preimage']);
    expect(vector.utxos).toHaveLength(3);
  });

  for (const name of ['null-preimage', 'concrete-preimage']) {
    it(`${name}: the tx carries the recorded unlocks and every input is accepted by Spend`, () => {
      const v = vector.variants.find((x) => x.name === name)!;
      const tx = Transaction.fromHex(v.txHex);
      expect(tx.inputs.map((inp) => inp.unlockingScript!.toHex())).toEqual(v.unlockingScripts);
      vector.utxos.forEach((u, i) => {
        expect({ input: i, ...spendInput(v.txHex, i, u) }).toEqual({ input: i, valid: true });
      });
    });
  }

  it('only the stateful input ends in <preimage><selector>; the stateless inputs carry no extra preimage', () => {
    for (const v of vector.variants) {
      expect(v.unlockingScripts[0]!.endsWith(encodePushData(v.preimages[0]!) + '00')).toBe(true);
      // P2PKH unlock is exactly <sig> <pubKey>.
      expect(v.unlockingScripts[1]!.endsWith(encodePushData(vector.pubKeyHex))).toBe(true);
      // The covenant's preimage appears once, in place, followed by nothing.
      expect(v.unlockingScripts[2]!.endsWith(encodePushData(v.preimages[2]!))).toBe(true);
      expect(v.unlockingScripts[2]!.split(v.preimages[2]!).length - 1).toBe(1);
    }
  });

  it('the pre-F-0158 shape (a trailing preimage push on the P2PKH input) is rejected by Spend', () => {
    const v = vector.variants[0]!;
    const tx = Transaction.fromHex(v.txHex);
    tx.inputs[1]!.unlockingScript = UnlockingScript.fromHex(
      v.unlockingScripts[1]! + encodePushData(v.preimages[1]!),
    );
    expect(spendInput(tx.toHex(), 1, vector.utxos[1]!).valid).toBe(false);
  });

  it('the recorded skeleton lengths are fresh and never below the real unlock', async () => {
    for (const v of vector.variants) {
      const { inputs } = await buildInputs(v.name === 'null-preimage' ? null : v.preimages[2]!);
      expect(inputs.map((inp) => buildContractUnlockSkeleton(inp).length)).toEqual(v.skeletonLengths);
      v.skeletonLengths.forEach((len, i) => {
        expect(len).toBeGreaterThanOrEqual(v.unlockingScripts[i]!.length / 2);
      });
    }
  });
});
