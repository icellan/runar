import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TestContract, ALICE, BOB, signTestMessage } from 'runar-testing';
import { createHash } from 'node:crypto';

const __dirname = dirname(fileURLToPath(import.meta.url));
const source = readFileSync(join(__dirname, 'CrossCovenantRef.runar.sol'), 'utf8');
const FILE_NAME = 'CrossCovenantRef.runar.sol';

const OWNER = ALICE.pubKey;
const SIG = signTestMessage(ALICE.privKey);
const BOB_SIG = signTestMessage(BOB.privKey);

function hash256hex(hex: string): string {
  const first = createHash('sha256').update(Buffer.from(hex, 'hex')).digest();
  return createHash('sha256').update(first).digest('hex');
}

describe('CrossCovenantRef (Solidity)', () => {
  // Simulate a referenced output: some bytes with an embedded state root
  // Layout: 16 bytes prefix + 32 bytes state root + 8 bytes suffix
  const prefix = 'aabbccddee0011223344556677889900';
  const stateRoot = 'deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef';
  const suffix = '0102030405060708';
  const referencedOutput = prefix + stateRoot + suffix;

  // Hash of the referenced output
  const outputHash = hash256hex(referencedOutput);

  describe('verifyAndExtract', () => {
    it('accepts valid output with correct state root', () => {
      const c = TestContract.fromSource(source, { sourceScriptHash: outputHash, owner: OWNER }, FILE_NAME);
      const r = c.call('verifyAndExtract', {
        sig: SIG,
        referencedOutput,
        expectedStateRoot: stateRoot,
        stateRootOffset: 16n, // prefix is 16 bytes
      });
      expect(r.success).toBe(true);
    });

    it('rejects a signature by another key, with every public value valid (F-0201)', () => {
      const c = TestContract.fromSource(source, { sourceScriptHash: outputHash, owner: OWNER }, FILE_NAME);
      const r = c.call('verifyAndExtract', {
        sig: BOB_SIG,
        referencedOutput,
        expectedStateRoot: stateRoot,
        stateRootOffset: 16n,
      });
      expect(r.success).toBe(false);
      expect(r.error).toMatch(/^checkSig: the signature is non-empty and does not verify/);
    });

    // F-1252: each row mismatches exactly ONE of the two conditions the contract
    // checks (the hash256 digest, the extracted root) and keeps the other valid.
    // That is established here from the bytes, independently of the contract, so
    // a row cannot pass because both conditions were broken. `success === false`
    // alone also accepts any interpreter failure; the interpreter reports a failed
    // assert() as exactly 'assert failed', which an arity, type or substr error does not.
    it.each([
      {
        name: 'rejects tampered output (wrong hash)',
        output: 'ff' + referencedOutput.slice(2),
        root: stateRoot,
        digestMatches: false,
        rootMatches: true,
      },
      {
        name: 'rejects wrong state root expectation',
        output: referencedOutput,
        root: '00'.repeat(32),
        digestMatches: true,
        rootMatches: false,
      },
    ])('$name', ({ output, root, digestMatches, rootMatches }) => {
      expect(hash256hex(output) === outputHash).toBe(digestMatches);
      // the 32 root bytes sit at byte offset 16 == hex offset 32
      expect(output.slice(32, 96) === root).toBe(rootMatches);
      const c = TestContract.fromSource(source, { sourceScriptHash: outputHash, owner: OWNER }, FILE_NAME);
      const r = c.call('verifyAndExtract', {
        sig: SIG,
        referencedOutput: output,
        expectedStateRoot: root,
        stateRootOffset: 16n,
      });
      expect(r.success).toBe(false);
      expect(r.error).toBe('assert failed');
    });
  });
});
