import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TestContract, ALICE, BOB, signTestMessage } from 'runar-testing';
import { compile } from 'runar-compiler';

const __dirname = dirname(fileURLToPath(import.meta.url));
const source = readFileSync(join(__dirname, 'P2Blake3PKH.runar.move'), 'utf8');
const FILE_NAME = 'P2Blake3PKH.runar.move';

// Real test key: ALICE's compressed pubkey and the harness's valid signature
// over the fixed test message (the interpreter does real ECDSA verification).
const PUBKEY = ALICE.pubKey;
const SIG = signTestMessage(ALICE.privKey);
// BLAKE3(ALICE.pubKey), pinned. Computed with the independent Go
// implementation lukechampine.com/blake3 v1.4.1 (not a Runar tier), which was
// first checked to reproduce all 11 official BLAKE3-team vectors vendored in
// conformance/runtime-vectors/blake3-official-kat.json. The interpreter's
// blake3Hash is real (not mocked), so this must match byte for byte.
const PUBKEY_HASH = '84de859dd71b784d98eabf064caa25673382224ebfdb30ad4a810ece857c95a7';
// A 32-byte hash that is not BLAKE3(PUBKEY): keeps the signature valid so the
// only failing gate is the hash commitment.
const WRONG_HASH = 'ab'.repeat(32);

describe('P2Blake3PKH (Move)', () => {
  it('accepts a valid unlock', () => {
    const contract = TestContract.fromSource(source, { pubKeyHash: PUBKEY_HASH }, FILE_NAME);
    const result = contract.call('unlock', { sig: SIG, pubKey: PUBKEY });
    expect(result.error).toBeUndefined();
    expect(result.success).toBe(true);
  });

  it('rejects a wrong pubkey hash even with a valid signature', () => {
    const contract = TestContract.fromSource(source, { pubKeyHash: WRONG_HASH }, FILE_NAME);
    const result = contract.call('unlock', { sig: SIG, pubKey: PUBKEY });
    expect(result.success).toBe(false);
  });

  it('rejects a wrong signature even with a matching pubkey hash', () => {
    const contract = TestContract.fromSource(source, { pubKeyHash: PUBKEY_HASH }, FILE_NAME);
    const result = contract.call('unlock', { sig: signTestMessage(BOB.privKey), pubKey: PUBKEY });
    expect(result.success).toBe(false);
  });

  it('is a stateless contract with no state tracking', () => {
    const contract = TestContract.fromSource(source, { pubKeyHash: PUBKEY_HASH }, FILE_NAME);
    expect(contract.state.pubKeyHash).toBeDefined();
    expect(compile(source, { fileName: FILE_NAME }).contract!.parentClass).toBe('SmartContract');
  });
});
