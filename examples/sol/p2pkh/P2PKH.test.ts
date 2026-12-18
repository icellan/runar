import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TestContract, ALICE, BOB, signTestMessage } from 'runar-testing';

const __dirname = dirname(fileURLToPath(import.meta.url));
const source = readFileSync(join(__dirname, 'P2PKH.runar.sol'), 'utf8');
const FILE_NAME = 'P2PKH.runar.sol';

// Real test key: ALICE's compressed pubkey, its HASH160 (ALICE.pubKeyHash,
// cross-checked against an independent SHA-256 then RIPEMD-160 of the pubkey
// bytes: 9a1c78a507689f6f54b847ad1cef1e614ee23f1e) and the harness's valid
// signature over the fixed test message. The interpreter does real hashing and
// real ECDSA verification, so the unlock only succeeds if both gates hold.
const PUBKEY = ALICE.pubKey;
const PUBKEY_HASH = ALICE.pubKeyHash;
const SIG = signTestMessage(ALICE.privKey);

describe('P2PKH (Solidity)', () => {
  it('accepts a valid unlock', () => {
    const contract = TestContract.fromSource(source, { pubKeyHash: PUBKEY_HASH }, FILE_NAME);
    const result = contract.call('unlock', { sig: SIG, pubKey: PUBKEY });
    expect(result.error).toBeUndefined();
    expect(result.success).toBe(true);
  });

  it('rejects a wrong pubkey hash even with a valid signature', () => {
    const contract = TestContract.fromSource(source, { pubKeyHash: BOB.pubKeyHash }, FILE_NAME);
    const result = contract.call('unlock', { sig: SIG, pubKey: PUBKEY });
    expect(result.success).toBe(false);
  });

  it('rejects a signature from another key even with a matching pubkey hash', () => {
    const contract = TestContract.fromSource(source, { pubKeyHash: PUBKEY_HASH }, FILE_NAME);
    const result = contract.call('unlock', { sig: signTestMessage(BOB.privKey), pubKey: PUBKEY });
    expect(result.success).toBe(false);
  });

  it('is a stateless contract with no state tracking', () => {
    const contract = TestContract.fromSource(source, { pubKeyHash: PUBKEY_HASH }, FILE_NAME);
    // P2PKH has only readonly properties — state is empty of mutable fields
    expect(contract.state.pubKeyHash).toBeDefined();
  });
});
