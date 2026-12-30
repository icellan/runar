import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { TestContract, slhKeygen, slhSign, SLH_SHA2_128s, ALICE, BOB, signTestMessage } from 'runar-testing';

/** Why the script leg of `TestContract` cannot run these calls, and where the script does run. */
const SIGNED_SIGNATURE =
  "the second signature signs the ECDSA signature's own bytes, so it cannot be moved to a real transaction; the script is spent in integration/go/slhdsa_test.go";

const __dirname = dirname(fileURLToPath(import.meta.url));
const source = readFileSync(join(__dirname, 'SPHINCSWallet.runar.sol'), 'utf8');
const FILE_NAME = 'SPHINCSWallet.runar.sol';

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

function hexToU8(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.slice(i, i + 2), 16);
  }
  return bytes;
}

function hash160(data: Uint8Array): Uint8Array {
  const sha = createHash('sha256').update(data).digest();
  return createHash('ripemd160').update(sha).digest();
}

// Real ECDSA key (ALICE from runar-testing test keys)
const ecdsaPubKeyHex = ALICE.pubKey;
const ecdsaPubKeyHashHex = ALICE.pubKeyHash;
const ecdsaSigHex = signTestMessage(ALICE.privKey);

// SLH-DSA keypair
const params = SLH_SHA2_128s;
const slhSeed = new Uint8Array(3 * params.n);
slhSeed[0] = 0x42;
const { sk, pk } = slhKeygen(params, slhSeed);
const slhdsaPubKeyHash = hash160(pk);

describe('SPHINCSWallet (Solidity, Hybrid ECDSA + SLH-DSA-SHA2-128s)', () => {
  it('accepts a valid hybrid spend', () => {
    const contract = TestContract.fromSource(source, {
      ecdsaPubKeyHash: ecdsaPubKeyHashHex,
      slhdsaPubKeyHash: toHex(slhdsaPubKeyHash),
    }, FILE_NAME);

    // Real ECDSA signature (signTestMessage uses deterministic RFC 6979)
    const ecdsaSigBytes = hexToU8(ecdsaSigHex);

    // SLH-DSA-sign the ECDSA signature bytes
    const slhdsaSig = slhSign(params, ecdsaSigBytes, sk);

    const result = contract.call('spend', {
      slhdsaSig: toHex(slhdsaSig),
      slhdsaPubKey: toHex(pk),
      sig: ecdsaSigHex,
      pubKey: ecdsaPubKeyHex,
    }, { interpreterOnly: SIGNED_SIGNATURE });
    expect(result.success).toBe(true);
  });

  it('rejects a tampered SLH-DSA signature', () => {
    const contract = TestContract.fromSource(source, {
      ecdsaPubKeyHash: ecdsaPubKeyHashHex,
      slhdsaPubKeyHash: toHex(slhdsaPubKeyHash),
    }, FILE_NAME);

    const ecdsaSigBytes = hexToU8(ecdsaSigHex);
    const slhdsaSig = slhSign(params, ecdsaSigBytes, sk);

    // Tamper with SLH-DSA signature
    const tampered = new Uint8Array(slhdsaSig);
    tampered[params.n + 10] ^= 0xff;

    const result = contract.call('spend', {
      slhdsaSig: toHex(tampered),
      slhdsaPubKey: toHex(pk),
      sig: ecdsaSigHex,
      pubKey: ecdsaPubKeyHex,
    }, { interpreterOnly: SIGNED_SIGNATURE });
    expect(result.success).toBe(false);
  });

  it('rejects wrong ECDSA public key hash', () => {
    const contract = TestContract.fromSource(source, {
      ecdsaPubKeyHash: ecdsaPubKeyHashHex,
      slhdsaPubKeyHash: toHex(slhdsaPubKeyHash),
    }, FILE_NAME);

    // BOB's pubkey whose hash160 won't match ALICE's ecdsaPubKeyHash
    const wrongEcdsaPubKeyHex = BOB.pubKey;

    const ecdsaSigBytes = hexToU8(ecdsaSigHex);
    const slhdsaSig = slhSign(params, ecdsaSigBytes, sk);

    const result = contract.call('spend', {
      slhdsaSig: toHex(slhdsaSig),
      slhdsaPubKey: toHex(pk),
      sig: ecdsaSigHex,
      pubKey: wrongEcdsaPubKeyHex,
    }, { interpreterOnly: SIGNED_SIGNATURE });
    expect(result.success).toBe(false);
  });

  it('binds the ECDSA key commitment: a valid Bob witness passes only under Bob\'s commitment (F-1142)', () => {
    // The existing "wrong ECDSA public key hash" case hands Bob's key to a
    // wallet together with Alice's signature, so a plain ECDSA failure would
    // satisfy it even if the HASH160 commitment check regressed. Here the
    // witness is internally consistent for Bob (Bob's key, Bob's signature,
    // SLH-DSA authorization over Bob's signature) and ONLY the stored ECDSA
    // commitment changes between the accepted control and the rejection.
    const bobSigHex = signTestMessage(BOB.privKey);
    const bobSlhdsaSig = slhSign(params, hexToU8(bobSigHex), sk);
    const witness = {
      slhdsaSig: toHex(bobSlhdsaSig),
      slhdsaPubKey: toHex(pk),
      sig: bobSigHex,
      pubKey: BOB.pubKey,
    };

    const underBob = TestContract.fromSource(source, {
      ecdsaPubKeyHash: BOB.pubKeyHash,
      slhdsaPubKeyHash: toHex(slhdsaPubKeyHash),
    }, FILE_NAME);
    expect(underBob.call('spend', witness, { interpreterOnly: SIGNED_SIGNATURE }).success).toBe(true);

    const underAlice = TestContract.fromSource(source, {
      ecdsaPubKeyHash: ecdsaPubKeyHashHex,
      slhdsaPubKeyHash: toHex(slhdsaPubKeyHash),
    }, FILE_NAME);
    expect(underAlice.call('spend', witness, { interpreterOnly: SIGNED_SIGNATURE }).success).toBe(false);
  });

  it('rejects wrong SLH-DSA public key hash', () => {
    const contract = TestContract.fromSource(source, {
      ecdsaPubKeyHash: ecdsaPubKeyHashHex,
      slhdsaPubKeyHash: toHex(slhdsaPubKeyHash),
    }, FILE_NAME);

    // Different SLH-DSA keypair whose hash160 won't match
    const wrongSeed = new Uint8Array(3 * params.n);
    wrongSeed.fill(0xFF);
    const wrongKP = slhKeygen(params, wrongSeed);
    const ecdsaSigBytes = hexToU8(ecdsaSigHex);
    const wrongSlhdsaSig = slhSign(params, ecdsaSigBytes, wrongKP.sk);

    const result = contract.call('spend', {
      slhdsaSig: toHex(wrongSlhdsaSig),
      slhdsaPubKey: toHex(wrongKP.pk),
      sig: ecdsaSigHex,
      pubKey: ecdsaPubKeyHex,
    }, { interpreterOnly: SIGNED_SIGNATURE });
    expect(result.success).toBe(false);
  });

  it('rejects SLH-DSA signed over wrong ECDSA sig', () => {
    const contract = TestContract.fromSource(source, {
      ecdsaPubKeyHash: ecdsaPubKeyHashHex,
      slhdsaPubKeyHash: toHex(slhdsaPubKeyHash),
    }, FILE_NAME);

    // Sign one set of bytes with SLH-DSA, but provide the real ECDSA sig
    const fakeBytes = new Uint8Array(72);
    fakeBytes[0] = 0x30;
    const slhdsaSig = slhSign(params, fakeBytes, sk);

    const result = contract.call('spend', {
      slhdsaSig: toHex(slhdsaSig),
      slhdsaPubKey: toHex(pk),
      sig: ecdsaSigHex,
      pubKey: ecdsaPubKeyHex,
    }, { interpreterOnly: SIGNED_SIGNATURE });
    expect(result.success).toBe(false);
  });

  it('accepts multiple spends from same SLH-DSA keypair (stateless)', () => {
    // Both spends use the same real ECDSA sig (deterministic) so SLH-DSA signs the same bytes
    const ecdsaSigBytes = hexToU8(ecdsaSigHex);
    const slhdsaSig1 = slhSign(params, ecdsaSigBytes, sk);

    const contract1 = TestContract.fromSource(source, {
      ecdsaPubKeyHash: ecdsaPubKeyHashHex,
      slhdsaPubKeyHash: toHex(slhdsaPubKeyHash),
    }, FILE_NAME);
    expect(contract1.call('spend', {
      slhdsaSig: toHex(slhdsaSig1),
      slhdsaPubKey: toHex(pk),
      sig: ecdsaSigHex,
      pubKey: ecdsaPubKeyHex,
    }, { interpreterOnly: SIGNED_SIGNATURE }).success).toBe(true);

    const slhdsaSig2 = slhSign(params, ecdsaSigBytes, sk);

    const contract2 = TestContract.fromSource(source, {
      ecdsaPubKeyHash: ecdsaPubKeyHashHex,
      slhdsaPubKeyHash: toHex(slhdsaPubKeyHash),
    }, FILE_NAME);
    expect(contract2.call('spend', {
      slhdsaSig: toHex(slhdsaSig2),
      slhdsaPubKey: toHex(pk),
      sig: ecdsaSigHex,
      pubKey: ecdsaPubKeyHex,
    }, { interpreterOnly: SIGNED_SIGNATURE }).success).toBe(true);
  });
});
