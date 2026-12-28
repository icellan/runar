/**
 * addRawOutput tests — verify that contracts using addRawOutput compile
 * and execute correctly in the interpreter.
 *
 * addRawOutput(satoshis, scriptBytes) creates an output with caller-specified
 * script bytes instead of the contract's own codePart. This enables protocols
 * that need heterogeneous outputs (e.g., paying to a P2PKH address alongside
 * a contract continuation).
 */

import { describe, it, expect } from 'vitest';
import { compile } from 'runar-compiler';
import { TestContract } from '../test-contract.js';
import { ALICE } from '../test-keys.js';
import { signTestMessage } from '../crypto/ecdsa.js';

const rawOutputSource = `
import { StatefulSmartContract, assert, checkSig, cat, toByteString } from 'runar-lang';
import type { PubKey, Sig, ByteString } from 'runar-lang';

class RawOutputContract extends StatefulSmartContract {
  owner: PubKey;
  counter: bigint;

  constructor(owner: PubKey, counter: bigint) {
    super(owner, counter);
    this.owner = owner;
    this.counter = counter;
  }

  public increment(sig: Sig, rawScript: ByteString) {
    assert(checkSig(sig, this.owner));
    this.addOutput(1n, this.owner, this.counter + 1n);
    this.addRawOutput(1n, rawScript);
  }
}
`;

const rawOutputFirstSource = `
import { StatefulSmartContract, assert, checkSig } from 'runar-lang';
import type { PubKey, Sig, ByteString } from 'runar-lang';

class RawFirst extends StatefulSmartContract {
  owner: PubKey;
  value: bigint;

  constructor(owner: PubKey, value: bigint) {
    super(owner, value);
    this.owner = owner;
    this.value = value;
  }

  public cancel(sig: Sig, payoutScript: ByteString) {
    assert(checkSig(sig, this.owner));
    this.addRawOutput(this.value, payoutScript);
    this.addOutput(1n, this.owner, 0n);
  }
}
`;

// F-0163: a raw output with no addOutput on its path names no input.
const rawOutputOnlySource = rawOutputFirstSource.replace('    this.addOutput(1n, this.owner, 0n);\n', '');

// F-0379: the intrinsic comes BEFORE the final assert on purpose. With the
// intrinsic last, the validator's "must end with an assert() call" error fires
// first and the test would pass without the stateless-intrinsic rule existing.
const statelessRawOutputSource = `
import { SmartContract, assert, checkSig } from 'runar-lang';
import type { PubKey, Sig, ByteString } from 'runar-lang';

class StatelessRaw extends SmartContract {
  readonly owner: PubKey;

  constructor(owner: PubKey) {
    super(owner);
    this.owner = owner;
  }

  public unlock(sig: Sig, script: ByteString) {
    this.addRawOutput(1n, script);
    assert(checkSig(sig, this.owner));
  }
}
`;

describe('addRawOutput', () => {
  describe('Compilation', () => {
    it('compiles a contract with addOutput + addRawOutput', () => {
      const result = compile(rawOutputSource, { fileName: 'RawOutputContract.runar.ts' });
      const errors = result.diagnostics.filter(d => d.severity === 'error');
      expect(errors).toHaveLength(0);
      expect(result.success).toBe(true);
    });

    it('compiles a contract with addRawOutput before addOutput', () => {
      const result = compile(rawOutputFirstSource, { fileName: 'RawFirst.runar.ts' });
      const errors = result.diagnostics.filter(d => d.severity === 'error');
      expect(errors).toHaveLength(0);
      expect(result.success).toBe(true);
    });

    it.each(['', '  /** @sighash SINGLE|FORKID */\n'])('refuses a contract with only addRawOutput (%j)', (directive) => {
      const source = rawOutputOnlySource.replace('  public cancel', `${directive}  public cancel`);
      const result = compile(source, { fileName: 'RawFirst.runar.ts' });
      const errors = result.diagnostics.filter(d => d.severity === 'error').map(d => d.message);
      expect(result.success).toBe(false);
      expect(errors).toHaveLength(1);
      expect(errors[0]).toContain("method 'cancel' declares a raw or data output on a path that reaches no addOutput()");
    });

    it('rejects addRawOutput in a stateless SmartContract', () => {
      const result = compile(statelessRawOutputSource, { fileName: 'StatelessRaw.runar.ts' });
      const errors = result.diagnostics.filter(d => d.severity === 'error');
      expect(errors.length).toBeGreaterThan(0);
      expect(errors.map(e => e.message).join('\n')).toMatch(
        /addRawOutput\(\) is only available in StatefulSmartContract/,
      );
      // And the refusal is not the unrelated terminal-assert error.
      expect(errors.map(e => e.message).join('\n')).not.toMatch(/must end with an assert/);
    });
  });

  describe('Interpreter execution (TestContract)', () => {
    const aliceSig = signTestMessage(ALICE.privKey);

    it('increment with raw output: interpreter succeeds and produces 2 outputs', () => {
      const contract = TestContract.fromSource(
        rawOutputSource,
        { owner: ALICE.pubKey, counter: 0n },
        'RawOutputContract.runar.ts',
      );
      const result = contract.call('increment', {
        sig: aliceSig,
        rawScript: '76a914' + '00'.repeat(20) + '88ac',
      });
      expect(result.success).toBe(true);
      expect(result.outputs).toHaveLength(2);
      expect(result.outputs![1]).toHaveProperty('_rawScript');
    });

    it('cancel with the raw output first: interpreter succeeds and keeps the order', () => {
      const contract = TestContract.fromSource(
        rawOutputFirstSource,
        { owner: ALICE.pubKey, value: 1000n },
        'RawFirst.runar.ts',
      );
      const result = contract.call('cancel', {
        sig: aliceSig,
        payoutScript: '76a914' + '00'.repeat(20) + '88ac',
      });
      expect(result.success).toBe(true);
      expect(result.outputs).toHaveLength(2);
      expect(result.outputs![0]).toHaveProperty('_rawScript');
      expect(result.outputs![1]).not.toHaveProperty('_rawScript');
    });
  });
});
