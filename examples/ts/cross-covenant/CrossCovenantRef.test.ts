import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TestContract, ALICE, BOB, signTestMessage } from 'runar-testing';
import { createHash } from 'node:crypto';

const __dirname = dirname(fileURLToPath(import.meta.url));
const source = readFileSync(join(__dirname, 'CrossCovenantRef.runar.ts'), 'utf8');

const OWNER = ALICE.pubKey;
const SIG = signTestMessage(ALICE.privKey);
const BOB_SIG = signTestMessage(BOB.privKey);

function hash256hex(hex: string): string {
  const first = createHash('sha256').update(Buffer.from(hex, 'hex')).digest();
  return createHash('sha256').update(first).digest('hex');
}

describe('CrossCovenantRef', () => {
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
      const c = TestContract.fromSource(source, { sourceScriptHash: outputHash, owner: OWNER });
      const r = c.call('verifyAndExtract', {
        sig: SIG,
        referencedOutput,
        expectedStateRoot: stateRoot,
        stateRootOffset: 16n, // prefix is 16 bytes
      });
      expect(r.success).toBe(true);
    });

    it('rejects a signature by another key, with every public value valid (F-0201)', () => {
      const c = TestContract.fromSource(source, { sourceScriptHash: outputHash, owner: OWNER });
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
      const c = TestContract.fromSource(source, { sourceScriptHash: outputHash, owner: OWNER });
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

// F-1004: the contract hashes the WHOLE argument and passes the offset straight to
// substr() on that same argument. It never parses output framing. So for a real
// serialized output (8-byte LE amount + varint + script) the digest covers the
// amount and varint too, and the offset counts from the first amount byte, not from
// the start of the script. The framing is checked here independently of the contract.
describe('CrossCovenantRef: serialized-output framing and offset origin', () => {
  const stateRoot = 'cafebabecafebabecafebabecafebabecafebabecafebabecafebabecafebabe';
  const script = '6a20' + stateRoot + '0401020304'; // OP_RETURN <32-byte root> <4-byte push>
  const amountLE = 'e803000000000000'; // 1000 satoshis, 8 bytes little-endian
  const scriptLen = script.length / 2;
  const varint = scriptLen.toString(16).padStart(2, '0'); // < 0xfd: one byte
  const output = amountLE + varint + script;
  const rootOffsetInScript = 2n;
  const rootOffsetInOutput = BigInt((amountLE.length + varint.length) / 2) + rootOffsetInScript;

  it('fixture is a canonical serialized output (independent framing check)', () => {
    const b = Buffer.from(output, 'hex');
    expect(b.readBigUInt64LE(0)).toBe(1000n);
    expect(b[8]).toBeLessThan(0xfd);
    expect(b[8]).toBe(b.length - 9); // the varint declares exactly the bytes that follow
    expect(b.subarray(9 + Number(rootOffsetInScript), 9 + Number(rootOffsetInScript) + 32).toString('hex')).toBe(stateRoot);
  });

  it('accepts the root at an offset counted from byte 0 of the hashed output', () => {
    const c = TestContract.fromSource(source, { sourceScriptHash: hash256hex(output), owner: OWNER });
    const r = c.call('verifyAndExtract', {
      sig: SIG,
      referencedOutput: output,
      expectedStateRoot: stateRoot,
      stateRootOffset: rootOffsetInOutput,
    });
    expect(r.success).toBe(true);
  });

  it('rejects the script-relative offset: the contract does not translate it', () => {
    const c = TestContract.fromSource(source, { sourceScriptHash: hash256hex(output), owner: OWNER });
    const r = c.call('verifyAndExtract', {
      sig: SIG,
      referencedOutput: output,
      expectedStateRoot: stateRoot,
      stateRootOffset: rootOffsetInScript,
    });
    expect(r.success).toBe(false);
    expect(r.error).toBe('assert failed');
  });

  it('the digest covers the amount and varint, not only the script', () => {
    const scriptOnlyDigest = hash256hex(script);
    const c = TestContract.fromSource(source, { sourceScriptHash: scriptOnlyDigest, owner: OWNER });
    const r = c.call('verifyAndExtract', {
      sig: SIG,
      referencedOutput: output,
      expectedStateRoot: stateRoot,
      stateRootOffset: rootOffsetInOutput,
    });
    expect(r.success).toBe(false);
    expect(r.error).toBe('assert failed');
  });
});
