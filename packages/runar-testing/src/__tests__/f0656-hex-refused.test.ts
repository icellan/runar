/**
 * F-0656: invalid hex was read as zero bytes (`zz` -> 0x00) and an odd length
 * dropped a nibble, so a mistyped value was tested as a different value.
 */
import { describe, expect, it } from 'vitest';
import { TestContract } from '../test-contract.js';
import { rabinVerifyHex } from '../crypto/rabin.js';
import { verifyTestMessageSigHex } from '../crypto/ecdsa.js';
import { computeHashOutputs } from '../mock-preimage.js';

const SRC = `import { SmartContract, assert } from 'runar-lang';
import type { ByteString } from 'runar-lang';
class H extends SmartContract {
  readonly k: ByteString;
  constructor(k: ByteString) { super(k); this.k = k; }
  public unlock(x: ByteString) { assert(x === this.k); }
}
`;

describe('invalid hex is refused', () => {
  const contract = () => TestContract.fromSource(SRC, { k: '00' });

  it.each(['zz', '0', '000', '0x00', '0g'])('TestContract.call refuses %j', (bad) => {
    expect(() => contract().call('unlock', { x: bad })).toThrow(/Invalid hex/);
  });

  it('TestContract.fromSource refuses it in a property', () => {
    expect(() => TestContract.fromSource(SRC, { k: 'zz' })).toThrow(/Invalid hex/);
  });

  it('accepts empty and upper-case hex', () => {
    expect(TestContract.fromSource(SRC, { k: 'AB' }).call('unlock', { x: 'ab' }).success).toBe(true);
    expect(TestContract.fromSource(SRC, { k: '' }).call('unlock', { x: '' }).success).toBe(true);
  });

  it('the Rabin, ECDSA and mock-preimage helpers refuse it', () => {
    expect(() => computeHashOutputs(['zz'])).toThrow(/Invalid hex/);
    expect(() => rabinVerifyHex('zz', 1n, '00', 77n)).toThrow(/Invalid hex/);
    expect(() => verifyTestMessageSigHex('zz', '02')).toThrow(/Invalid hex/);
  });
});
