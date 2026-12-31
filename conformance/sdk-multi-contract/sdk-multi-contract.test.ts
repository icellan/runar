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
import { LocalSigner } from '../../packages/runar-sdk/src/signers/local.js';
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

/**
 * F-0204: a null Sig is signed over the part of the locking script the artifact
 * records for it. `SigThenPre.spend` checks its signature before the preimage,
 * so that is the whole script; the assembler used to sign the part after the
 * OP_CODESEPARATOR.
 *
 * multi-contract.ts is TS-only, but this transaction (the contract, then a P2PKH
 * input, to one P2PKH output) is also the one `call()` builds for the
 * `sigFirstFunded` case of sdk-call/script-code-params.json, which every SDK
 * replays. Equality with that case ties the assembler to the other tiers.
 */
describe('F-0204 sdk-multi-contract vector — a signature checked before the preimage', () => {
  const c = vector.signatureFirst;
  const pin = JSON.parse(
    readFileSync(new URL('../sdk-call/script-code-params.json', import.meta.url), 'utf8'),
  );

  it('every input is accepted by Spend', () => {
    const tx = Transaction.fromHex(c.txHex);
    expect(tx.inputs.map((inp) => inp.unlockingScript!.toHex())).toEqual(c.unlockingScripts);
    expect(c.utxos.map((u, i) => spendInput(c.txHex, i, u))).toEqual([{ valid: true }, { valid: true }]);
  });

  it('is byte for byte the transaction all seven SDKs replay', () => {
    expect(c.utxos).toEqual([pin.contracts.SigThenPre.contractUtxo, pin.fundingUtxo]);
    expect(c.txHex).toBe(pin.cases.sigFirstFunded.broadcastTxHex);
  });

  it('the signature the assembler made before F-0204 is refused by Spend', async () => {
    const script = c.utxos[0]!.script;
    // The artifact's offset, moved by the 33 bytes the key adds to its placeholder.
    const separator = pin.contracts.SigThenPre.artifact.codeSeparatorIndices[0] + 33;
    expect(script.slice(separator * 2, separator * 2 + 2)).toBe('ab');
    const signer = new LocalSigner(vector.privKeyHex);
    const unlockOver = async (part: string) =>
      encodePushData(await signer.sign(c.txHex, 0, part, c.utxos[0]!.satoshis)) + encodePushData(c.preimages[0]!);
    expect(await unlockOver(script)).toBe(c.unlockingScripts[0]);
    const tx = Transaction.fromHex(c.txHex);
    tx.inputs[0]!.unlockingScript = UnlockingScript.fromHex(await unlockOver(script.slice((separator + 1) * 2)));
    expect(spendInput(tx.toHex(), 0, c.utxos[0]!).valid).toBe(false);
  });

  it('the recorded skeleton lengths are never below the real unlock', () => {
    c.skeletonLengths.forEach((len, i) => {
      expect(len).toBeGreaterThanOrEqual(c.unlockingScripts[i]!.length / 2);
    });
  });
});
