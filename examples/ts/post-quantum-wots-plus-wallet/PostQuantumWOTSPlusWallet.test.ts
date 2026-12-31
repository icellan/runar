import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { TestContract, wotsPlusKeygen, wotsPlusSign, ALICE, signTestMessage } from 'runar-testing';
import { compile } from 'runar-compiler';
import { RunarContract } from 'runar-sdk';

/** Why the script leg of `TestContract` cannot run these calls, and where the script does run. */
const SIGNED_SIGNATURE =
  "the second signature signs the ECDSA signature's own bytes, so it cannot be moved to a real transaction; the script is spent in integration/go/wots_plus_test.go";

const __dirname = dirname(fileURLToPath(import.meta.url));
const FILE_NAME = 'PostQuantumWOTSPlusWallet.runar.ts';
const source = readFileSync(join(__dirname, FILE_NAME), 'utf8');

const toHex = (b: Uint8Array): string => Buffer.from(b).toString('hex');
const fromHex = (h: string): Uint8Array => new Uint8Array(Buffer.from(h, 'hex'));
const sha256 = (b: Uint8Array): Uint8Array => new Uint8Array(createHash('sha256').update(b).digest());
const hash160 = (b: Uint8Array): Uint8Array =>
  new Uint8Array(createHash('ripemd160').update(createHash('sha256').update(b).digest()).digest());

// Real ECDSA signature by the ALICE test key.
const ecdsaPubKeyHex = ALICE.pubKey;
const ecdsaSigHex = signTestMessage(ALICE.privKey);
const ecdsaSig = fromHex(ecdsaSigHex);

// RFC 8391 WOTS+ key: XMSS OTS address (type 0) and L-tree address (type 1), leaf 3.
const otsAddress = new Uint8Array(20); otsAddress[19] = 3;
const ltreeAddress = new Uint8Array(20); ltreeAddress[15] = 1; ltreeAddress[19] = 3;
const kp = wotsPlusKeygen({
  skSeed: new Uint8Array(32).fill(0x42), pubSeed: new Uint8Array(32).fill(0x13), otsAddress, ltreeAddress,
});

const contract = () => TestContract.fromSource(source, {
  ecdsaPubKeyHash: toHex(hash160(fromHex(ecdsaPubKeyHex))),
  wotsPubKeyHash: toHex(sha256(kp.pubkey)),
}, FILE_NAME);

const spend = (wotsSig: Uint8Array, wotsPubKey = kp.pubkey, pubKey = ecdsaPubKeyHex) =>
  contract().call('spend', { wotsSig: toHex(wotsSig), wotsPubKey: toHex(wotsPubKey), sig: ecdsaSigHex, pubKey }, { interpreterOnly: SIGNED_SIGNATURE }).success;

describe('PostQuantumWOTSPlusWallet (TypeScript)', () => {
  it('accepts a valid hybrid spend (WOTS+ over sha256 of the ECDSA signature)', () => {
    expect(spend(wotsPlusSign(sha256(ecdsaSig), kp))).toBe(true);
  });

  it('rejects a tampered WOTS+ signature', () => {
    const sig = wotsPlusSign(sha256(ecdsaSig), kp);
    sig[100]! ^= 0xff;
    expect(spend(sig)).toBe(false);
  });

  it('rejects WOTS+ signed over a different digest', () => {
    expect(spend(wotsPlusSign(new Uint8Array(32).fill(0x77), kp))).toBe(false);
  });

  it('rejects a WOTS+ key whose sha256 is not committed', () => {
    const other = wotsPlusKeygen({ skSeed: new Uint8Array(32).fill(0x99), pubSeed: new Uint8Array(32).fill(0x77) });
    expect(spend(wotsPlusSign(sha256(ecdsaSig), other), other.pubkey)).toBe(false);
  });

  it('rejects an ECDSA public key whose hash160 is not committed', () => {
    const wrong = new Uint8Array(33).fill(0xff); wrong[0] = 0x03;
    expect(spend(wotsPlusSign(sha256(ecdsaSig), kp), kp.pubkey, toHex(wrong))).toBe(false);
  });

  // The committed key hash is a template slot a wallet fills. Typed Sha256, the
  // artifact pins it at 32 bytes and the SDK refuses any other width: a 31- or
  // 33-byte value would deploy an output no sha256(wotsPubKey) can ever match.
  it('pins the wotsPubKeyHash slot at 32 bytes and refuses other widths', () => {
    const artifact = compile(source, { fileName: FILE_NAME }).artifact!;
    const slot = artifact.constructorSlots!.find((s) => s.name === 'wotsPubKeyHash')!;
    expect(slot.type).toBe('Sha256');
    expect(slot.fixedValueByteLength).toBe(32);
    const pkh = toHex(hash160(fromHex(ecdsaPubKeyHex)));
    expect(() => new RunarContract(artifact, [pkh, toHex(sha256(kp.pubkey))]).getLockingScript()).not.toThrow();
    for (const n of [31, 33]) {
      expect(() => new RunarContract(artifact, [pkh, 'ab'.repeat(n)])).toThrow(/exactly 32 bytes/);
    }
  });
});
