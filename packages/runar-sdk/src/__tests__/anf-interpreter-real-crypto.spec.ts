import { describe, it, expect } from 'vitest';
import { Hash, PrivateKey, Utils } from '@bsv/sdk';

import {
  computeNewState,
  executeStrict,
  executeOnChainAuthoritative,
  AssertionFailureError,
} from '../anf-interpreter.js';
import * as RunarSdk from '../index.js';
import type { ANFProgram, RunarArtifact } from 'runar-ir-schema';

// ---------------------------------------------------------------------------
// Real-crypto mode: executeOnChainAuthoritative.
//
// Asserts the third execution mode actually does ECDSA + SHA-256 preimage
// verification against a caller-supplied sighash, and that the existing
// lenient + strict modes still mock crypto so they don't regress.
// ---------------------------------------------------------------------------

const TEST_PRIV_HEX =
  // Deterministic test private key (not a real key — fixture only).
  'aa11bb22cc33dd44ee55ff667788990011223344556677889900aabbccddeeff';

function deterministicSighash(): number[] {
  // Any 32-byte digest will do for this test — the on-chain VM doesn't
  // care how the sighash was derived, only that signatures verify against
  // it. We pick `SHA256("runar-sdk-anf-real-crypto-test")` for reproducibility.
  return Hash.sha256(
    Utils.toArray('runar-sdk-anf-real-crypto-test', 'utf8'),
  );
}

function makeP2PKHGuardANF(): ANFProgram {
  // Stateful Guard{ value }: unlock(sig, pk) calls checkSig and asserts on it,
  // then bumps `value` to 1. On-chain, this fails when the signature is
  // garbage; in lenient + strict modes (where checkSig is mocked) it passes
  // regardless.
  return {
    contractName: 'Guard',
    properties: [{ name: 'value', type: 'bigint', readonly: false }],
    methods: [{
      name: 'unlock',
      params: [
        { name: 'sig', type: 'Sig' },
        { name: 'pk', type: 'PubKey' },
      ],
      body: [
        { name: 'sigArg', value: { kind: 'load_param', name: 'sig' } },
        { name: 'pkArg', value: { kind: 'load_param', name: 'pk' } },
        { name: 'sigOk', value: { kind: 'call', func: 'checkSig', args: ['sigArg', 'pkArg'] } },
        { name: 'assertSig', value: { kind: 'assert', value: 'sigOk' } },
        { name: 'one', value: { kind: 'load_const', value: 1n } },
        { name: 'upd', value: { kind: 'update_prop', name: 'value', value: 'one' } },
      ],
      isPublic: true,
    }],
  };
}

/** The artifact of a contract whose whole code is OP_1. */
const op1Artifact = (contractName: string): RunarArtifact => ({
  version: 'runar-v1.0.0-rc.1', compilerVersion: '1.0.0-rc.1', contractName, script: '51', asm: 'OP_1', buildTimestamp: '',
  abi: {
    constructor: { params: [] },
    methods: [{ name: 'unlock', params: [{ name: 'preimage', type: 'SigHashPreimage' }], isPublic: true }],
  },
});

/** A preimage of zeros except for its scriptCode and its sighash type. */
const preimageOf = (script: string): string =>
  '00'.repeat(104) + (script.length / 2).toString(16).padStart(2, '0') + script + '00'.repeat(48) + '41000000';

function makePreimageGuardANF(): ANFProgram {
  // unlock(preimage): assert(checkPreimage(preimage)); value = 1.
  return {
    contractName: 'PreimageGuard',
    properties: [{ name: 'value', type: 'bigint', readonly: false }],
    methods: [{
      name: 'unlock',
      params: [{ name: 'preimage', type: 'SigHashPreimage' }],
      body: [
        { name: 'pre', value: { kind: 'load_param', name: 'preimage' } },
        { name: 'preOk', value: { kind: 'call', func: 'checkPreimage', args: ['pre'] } },
        { name: 'assertPre', value: { kind: 'assert', value: 'preOk' } },
        { name: 'one', value: { kind: 'load_const', value: 1n } },
        { name: 'upd', value: { kind: 'update_prop', name: 'value', value: 'one' } },
      ],
      isPublic: true,
    }],
  };
}

function makeMultisigGuardANF(): ANFProgram {
  // unlock(sigs, pks): assert(checkMultiSig(sigs, pks)); value = 1.
  return {
    contractName: 'MultisigGuard',
    properties: [{ name: 'value', type: 'bigint', readonly: false }],
    methods: [{
      name: 'unlock',
      params: [
        { name: 'sigs', type: 'Sig[]' },
        { name: 'pks', type: 'PubKey[]' },
      ],
      body: [
        { name: 'sigsArg', value: { kind: 'load_param', name: 'sigs' } },
        { name: 'pksArg', value: { kind: 'load_param', name: 'pks' } },
        { name: 'msigOk', value: { kind: 'call', func: 'checkMultiSig', args: ['sigsArg', 'pksArg'] } },
        { name: 'assertMsig', value: { kind: 'assert', value: 'msigOk' } },
        { name: 'one', value: { kind: 'load_const', value: 1n } },
        { name: 'upd', value: { kind: 'update_prop', name: 'value', value: 'one' } },
      ],
      isPublic: true,
    }],
  };
}

// N-198: a NON-EMPTY signature that does not verify aborts the script under
// NULLFAIL (BIP146) on a node, so the interpreter throws a plain Error there,
// not an AssertionFailureError from the enclosing assert.
const NULLFAIL_ABORT = /non-empty and does not verify \(NULLFAIL\) — OP_CHECKSIG aborts/;

describe('ANF interpreter — executeOnChainAuthoritative', () => {
  const sighash = deterministicSighash();
  const sighashHex = Utils.toHex(sighash);

  // Sign the sighash directly via the raw ECDSA primitive (no extra
  // hashing). The interpreter's real-crypto mode mirrors the on-chain
  // CHECKSIG semantic where ECDSA verifies the signature against the
  // BIP-143 sighash itself, with no additional sha256 layer. Going
  // through `PrivateKey.sign(msg)` + `PublicKey.verify(msg, sig)` would
  // sha256 the supplied bytes on both sides — self-consistent for a
  // single-SDK round-trip but incompatible with cross-tier verifiers
  // (Go / Rust / Python / Ruby / Java / Zig) that ECDSA-verify the
  // sighash directly. The signature carries a 0x41 (SIGHASH_ALL|FORKID)
  // sighash-type byte: on-chain mode aborts on bare DER, as OP_CHECKSIG does
  // (N-255).
  const priv = PrivateKey.fromHex(TEST_PRIV_HEX);
  const pubHex = priv.toPublicKey().toDER('hex') as string;
  const sigDerHex = (() => {
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    const { sign: ecdsaSignRaw } = require('@bsv/sdk/primitives/ECDSA');
    const { BigNumber } = require('@bsv/sdk');
    const msgBN = new BigNumber(sighash);
    const sig = ecdsaSignRaw(msgBN, priv, true);
    return (sig.toDER('hex') as string) + '41';
  })();

  // ECDSA — checkSig
  describe('checkSig', () => {
    const anf = makeP2PKHGuardANF();

    it('passes with a real signature against the supplied sighash', () => {
      const result = executeOnChainAuthoritative(
        anf,
        'unlock',
        { value: 0n },
        { sig: sigDerHex, pk: pubHex },
        [],
        { sighash: sighashHex },
      );
      expect(result.state.value).toBe(1n);
    });

    it('aborts under NULLFAIL (not an assert) when signature is corrupted', () => {
      // Zero the last byte of s (before the sighash-type byte) — invalidates
      // the signature.
      const broken = sigDerHex.slice(0, -4) + '00' + sigDerHex.slice(-2);
      expect(() => executeOnChainAuthoritative(
        anf,
        'unlock',
        { value: 0n },
        { sig: broken, pk: pubHex },
        [],
        { sighash: sighashHex },
      )).toThrow(NULLFAIL_ABORT);
    });

    it('aborts under NULLFAIL (not an assert) when pubkey does not match the signing key', () => {
      const otherPub = PrivateKey.fromHex(
        '11'.repeat(32),
      ).toPublicKey().toDER('hex') as string;
      expect(() => executeOnChainAuthoritative(
        anf,
        'unlock',
        { value: 0n },
        { sig: sigDerHex, pk: otherPub },
        [],
        { sighash: sighashHex },
      )).toThrow(NULLFAIL_ABORT);
    });

    it('aborts under NULLFAIL (not an assert) when sighash differs from the one signed', () => {
      const otherSighash = Hash.sha256(
        Utils.toArray('different-message', 'utf8'),
      );
      expect(() => executeOnChainAuthoritative(
        anf,
        'unlock',
        { value: 0n },
        { sig: sigDerHex, pk: pubHex },
        [],
        { sighash: otherSighash },
      )).toThrow(NULLFAIL_ABORT);
    });
  });

  // checkPreimage — verifies hash256(preimage) === sighash
  describe('checkPreimage', () => {
    const anf = makePreimageGuardANF();
    const artifact = op1Artifact('PreimageGuard');
    // The script of the contract with `value` 0, and the sighash of the preimage.
    const preimageHex = preimageOf(`516a${'00'.repeat(8)}`);
    const preimageBytes = Utils.toArray(preimageHex, 'hex');
    const matchingSighash = Hash.hash256(preimageBytes);

    it('passes when hash256(preimage) === sighash', () => {
      const result = executeOnChainAuthoritative(
        anf,
        'unlock',
        { value: 0n },
        { preimage: preimageHex },
        [],
        { sighash: matchingSighash, artifact },
      );
      expect(result.state.value).toBe(1n);
    });

    it('throws AssertionFailureError when preimage hashes to a different sighash', () => {
      // Use the deterministic sighash above (which doesn't match this preimage).
      expect(() => executeOnChainAuthoritative(
        anf,
        'unlock',
        { value: 0n },
        { preimage: preimageHex },
        [],
        { sighash: sighashHex },
      )).toThrow(AssertionFailureError);
    });

    it('throws AssertionFailureError when preimage is corrupted', () => {
      const corrupted = 'aa' + preimageHex.slice(2);
      expect(() => executeOnChainAuthoritative(
        anf,
        'unlock',
        { value: 0n },
        { preimage: corrupted },
        [],
        { sighash: matchingSighash },
      )).toThrow(AssertionFailureError);
    });
  });

  // checkMultiSig — OP_CHECKMULTISIG as Spend runs it, plus NULLFAIL (N-259).
  describe('checkMultiSig', () => {
    const anf = makeMultisigGuardANF();
    const priv2 = PrivateKey.fromHex('22'.repeat(32));
    const pub2 = priv2.toPublicKey().toDER('hex') as string;
    // Same raw-ECDSA sign rationale as the checkSig case above — the
    // interpreter's verifier ECDSA-verifies against the sighash directly
    // with no extra sha256 layer.
    const sig2 = (() => {
      // eslint-disable-next-line @typescript-eslint/no-var-requires
      const { sign: ecdsaSignRaw } = require('@bsv/sdk/primitives/ECDSA');
      const { BigNumber } = require('@bsv/sdk');
      const msgBN = new BigNumber(sighash);
      return (ecdsaSignRaw(msgBN, priv2, true).toDER('hex') as string) + '41';
    })();

    it('passes when both sigs verify against a 2-of-2 pubkey set', () => {
      const result = executeOnChainAuthoritative(
        anf,
        'unlock',
        { value: 0n },
        { sigs: [sigDerHex, sig2], pks: [pubHex, pub2] },
        [],
        { sighash: sighashHex },
      );
      expect(result.state.value).toBe(1n);
    });

    it('aborts under NULLFAIL (not an assert) when one signature is corrupted', () => {
      // N-259: a failing OP_CHECKMULTISIG with a non-empty signature aborts on
      // a node under NULLFAIL (BIP146), so the interpreter throws a plain Error.
      const broken = sig2.slice(0, -4) + '00' + sig2.slice(-2);
      let err: unknown;
      try {
        executeOnChainAuthoritative(
          anf,
          'unlock',
          { value: 0n },
          { sigs: [sigDerHex, broken], pks: [pubHex, pub2] },
          [],
          { sighash: sighashHex },
        );
      } catch (e) { err = e; }
      expect(err).toBeInstanceOf(Error);
      expect(err).not.toBeInstanceOf(AssertionFailureError);
      expect((err as Error).message).toMatch(/check fails \(NULLFAIL\) — OP_CHECKMULTISIG aborts/);
    });
  });

  // F-0004: crypto that lives in a PRIVATE helper.
  //
  // A private method is a `method_call` in the ANF and the interpreter recurses
  // into its body. That recursion used to drop the strict context, and with it
  // `realCrypto`, so a helper's checkSig / checkPreimage fell back to the mock
  // and returned true: on-chain mode accepted a spend authenticated by the
  // wrong key.
  //
  // The attack input is not a corrupted blob: it is a well-formed, strict-DER,
  // low-S signature over the CORRECT sighash, made with a key other than the
  // one the contract is locked to. Only real ECDSA against `this.pk` rejects it.
  //
  // Proves: executeOnChainAuthoritative runs real checkSig and real
  // checkPreimage inside a private helper. Does NOT prove the helper path for
  // checkMultiSig (same evalCall argument, not separately exercised), nor
  // anything about the other six SDK tiers' interpreters.
  describe('crypto inside a private helper (F-0004)', () => {
    function makeHelperAuthANF(): ANFProgram {
      // private auth(sig): boolean { return checkSig(sig, this.pk); }
      // public unlock(sig) { assert(this.auth(sig)); }
      return {
        contractName: 'HelperAuth',
        properties: [{ name: 'pk', type: 'PubKey', readonly: true }],
        methods: [
          {
            name: 'auth',
            params: [{ name: 'sig', type: 'Sig' }],
            body: [
              { name: 't0', value: { kind: 'load_param', name: 'sig' } },
              { name: 't1', value: { kind: 'load_prop', name: 'pk' } },
              { name: 't2', value: { kind: 'call', func: 'checkSig', args: ['t0', 't1'] } },
            ],
            isPublic: false,
          },
          {
            name: 'unlock',
            params: [{ name: 'sig', type: 'Sig' }],
            body: [
              { name: 't0', value: { kind: 'load_param', name: 'sig' } },
              { name: 't1', value: { kind: 'load_const', value: '@this' } },
              { name: 't2', value: { kind: 'method_call', object: 't1', method: 'auth', args: ['t0'] } },
              { name: 't3', value: { kind: 'assert', value: 't2' } },
            ],
            isPublic: true,
          },
        ],
      };
    }

    function makeHelperPreimageANF(): ANFProgram {
      // private pre(p): boolean { return checkPreimage(p); }
      // public unlock(preimage) { assert(this.pre(preimage)); }
      return {
        contractName: 'HelperPreimage',
        properties: [],
        methods: [
          {
            name: 'pre',
            params: [{ name: 'p', type: 'SigHashPreimage' }],
            body: [
              { name: 't0', value: { kind: 'load_param', name: 'p' } },
              { name: 't1', value: { kind: 'call', func: 'checkPreimage', args: ['t0'] } },
            ],
            isPublic: false,
          },
          {
            name: 'unlock',
            params: [{ name: 'preimage', type: 'SigHashPreimage' }],
            body: [
              { name: 't0', value: { kind: 'load_param', name: 'preimage' } },
              { name: 't1', value: { kind: 'load_const', value: '@this' } },
              { name: 't2', value: { kind: 'method_call', object: 't1', method: 'pre', args: ['t0'] } },
              { name: 't3', value: { kind: 'assert', value: 't2' } },
            ],
            isPublic: true,
          },
        ],
      };
    }

    const anf = makeHelperAuthANF();
    const wrongKeySigHex = (() => {
      // eslint-disable-next-line @typescript-eslint/no-var-requires
      const { sign: ecdsaSignRaw } = require('@bsv/sdk/primitives/ECDSA');
      const { BigNumber } = require('@bsv/sdk');
      const attacker = PrivateKey.fromHex('11'.repeat(32));
      const sig = ecdsaSignRaw(new BigNumber(sighash), attacker, true);
      return (sig.toDER('hex') as string) + '41';
    })();

    it('control: the right key passes through the helper', () => {
      expect(() => executeOnChainAuthoritative(
        anf, 'unlock', {}, { sig: sigDerHex }, [pubHex], { sighash: sighashHex },
      )).not.toThrow();
    });

    it('aborts under NULLFAIL when the helper checkSig gets a signature by a different key', () => {
      expect(() => executeOnChainAuthoritative(
        anf, 'unlock', {}, { sig: wrongKeySigHex }, [pubHex], { sighash: sighashHex },
      )).toThrow(NULLFAIL_ABORT);
    });

    it('throws AssertionFailureError when the helper checkPreimage gets a preimage of another sighash', () => {
      const preAnf = makeHelperPreimageANF();
      const preimageHex = preimageOf('51');
      const matching = Hash.hash256(Utils.toArray(preimageHex, 'hex'));
      // control: the matching sighash passes
      expect(() => executeOnChainAuthoritative(
        preAnf, 'unlock', {}, { preimage: preimageHex }, [], { sighash: matching, artifact: op1Artifact('HelperPreimage') },
      )).not.toThrow();
      expect(() => executeOnChainAuthoritative(
        preAnf, 'unlock', {}, { preimage: preimageHex }, [], { sighash: sighashHex },
      )).toThrow(AssertionFailureError);
    });

    it('plain strict mode still mocks a helper checkSig', () => {
      expect(() => executeStrict(anf, 'unlock', {}, { sig: wrongKeySigHex }, [pubHex])).not.toThrow();
    });
  });

  // Mode parity: lenient + strict still mock crypto.
  describe('lenient + strict modes still mock crypto (no regression)', () => {
    const anf = makeP2PKHGuardANF();

    it('lenient computeNewState passes with garbage sig/pk', () => {
      const result = computeNewState(
        anf, 'unlock', { value: 0n }, { sig: 'deadbeef', pk: 'cafebabe' },
      );
      expect(result.value).toBe(1n);
    });

    it('strict executeStrict passes with garbage sig/pk', () => {
      const result = executeStrict(
        anf, 'unlock', { value: 0n }, { sig: 'deadbeef', pk: 'cafebabe' },
      );
      expect(result.state.value).toBe(1n);
    });
  });

  // Surface-area sanity.
  describe('error surface', () => {
    it('throws if the supplied sighash is not exactly 32 bytes', () => {
      const anf = makeP2PKHGuardANF();
      expect(() => executeOnChainAuthoritative(
        anf,
        'unlock',
        { value: 0n },
        { sig: sigDerHex, pk: pubHex },
        [],
        { sighash: 'aa'.repeat(20) },
      )).toThrow(/sighash must be exactly 32 bytes/);
    });

    it('exposes executeOnChainAuthoritative + OnChainCryptoContext from the package entry point', () => {
      expect(typeof RunarSdk.executeOnChainAuthoritative).toBe('function');
      expect(RunarSdk.executeOnChainAuthoritative).toBe(executeOnChainAuthoritative);
    });
  });
});
