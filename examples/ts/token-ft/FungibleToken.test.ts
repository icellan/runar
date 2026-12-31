// INTERPRETER-ONLY: spendability covered by conformance/witnesses/real-crypto/token-ft.json
// (real deploy->call->@bsv/sdk Spend on THIS source, with a pinned expectedState).
// merge runs on Spend in tests/f0229-token-merge-post-genesis.test.ts.
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { TestContract, ALICE, BOB, signTestMessage } from 'runar-testing';

/** Why the script leg of `TestContract` cannot run these calls, and where the script does run. */
const MOCK_SCRIPT_CODE =
  'these rows mock a scriptCode that is not the compiled contract; the merge script is spent in tests/f0229-token-merge-post-genesis.test.ts';

const __dirname = dirname(fileURLToPath(import.meta.url));
const source = readFileSync(join(__dirname, 'FungibleTokenExample.runar.ts'), 'utf8');

const TOKEN_ID = 'deadbeef';
const ALICE_SIG = signTestMessage(ALICE.privKey);
const SATS = 1000n;

// Mock allPrevouts: 2 outpoints × 36 bytes = 72 bytes of zeros
const MOCK_PREVOUTS = '00'.repeat(72);

// Compute hash256(allPrevouts) for the mock preimage
function hash256(hexData: string): Uint8Array {
  const buf = Buffer.from(hexData, 'hex');
  const sha1 = createHash('sha256').update(buf).digest();
  const sha2 = createHash('sha256').update(sha1).digest();
  return new Uint8Array(sha2);
}

function hexToBytes(hex: string): Uint8Array {
  return new Uint8Array(Buffer.from(hex, 'hex'));
}

function u16le(n: number): string {
  const buf = Buffer.alloc(2);
  buf.writeUInt16LE(n);
  return buf.toString('hex');
}

function u64le(n: bigint): string {
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64LE(n);
  return buf.toString('hex');
}

function compactSizeHex(n: number): string {
  if (n < 253) return n.toString(16).padStart(2, '0');
  if (n <= 0xffff) return 'fd' + u16le(n);
  if (n === 0x10000) return 'fe00000100';
  throw new Error(`CompactSize ${n} too large for this test`);
}

function buildParentTx(outCount: number, output0ScriptHex: string): string {
  const version = '01000000';
  const input = '00'.repeat(36) + '00' + 'ffffffff';
  const dummyOut = '00'.repeat(8) + '00';
  const out0 = u64le(1n) + compactSizeHex(output0ScriptHex.length / 2) + output0ScriptHex;
  if (outCount < 1) throw new Error('need output 0');
  return version + '01' + input + compactSizeHex(outCount) + out0 + dummyOut.repeat(outCount - 1) + '00000000';
}

const MOCK_HASH_PREVOUTS = hash256(MOCK_PREVOUTS);

describe('FungibleToken', () => {
  function makeToken(owner = ALICE.pubKey, balance = 100n) {
    return TestContract.fromSource(source, {
      owner,
      balance,
      mergeBalance: 0n,
      tokenId: TOKEN_ID,
    });
  }

  describe('transfer (split)', () => {
    it('creates two outputs with correct balances', () => {
      const token = makeToken();
      const result = token.call('transfer', {
        sig: ALICE_SIG,
        to: BOB.pubKey,
        amount: 30n,
        outputSatoshis: SATS,
      });
      expect(result.success).toBe(true);
      expect(result.outputs).toHaveLength(2);
      expect(result.outputs[0]!.balance).toBe(30n);
      expect(result.outputs[0]!.mergeBalance).toBe(0n);
      expect(result.outputs[1]!.balance).toBe(70n);
      expect(result.outputs[1]!.mergeBalance).toBe(0n);
    });

    it('assigns correct owners to outputs', () => {
      const token = makeToken();
      const result = token.call('transfer', {
        sig: ALICE_SIG,
        to: BOB.pubKey,
        amount: 30n,
        outputSatoshis: SATS,
      });
      expect(result.outputs[0]!.owner).toBe(BOB.pubKey);
      expect(result.outputs[1]!.owner).toBe(ALICE.pubKey);
    });

    it('sets satoshis on each output', () => {
      const token = makeToken();
      const result = token.call('transfer', {
        sig: ALICE_SIG,
        to: BOB.pubKey,
        amount: 30n,
        outputSatoshis: SATS,
      });
      expect(result.outputs[0]!.satoshis).toBe(SATS);
      expect(result.outputs[1]!.satoshis).toBe(SATS);
    });

    it('rejects transfer of zero amount', () => {
      const token = makeToken();
      const result = token.call('transfer', {
        sig: ALICE_SIG,
        to: BOB.pubKey,
        amount: 0n,
        outputSatoshis: SATS,
      });
      expect(result.success).toBe(false);
    });

    it('rejects transfer exceeding balance', () => {
      const token = makeToken(ALICE.pubKey, 100n);
      const result = token.call('transfer', {
        sig: ALICE_SIG,
        to: BOB.pubKey,
        amount: 200n,
        outputSatoshis: SATS,
      });
      expect(result.success).toBe(false);
    });
  });

  describe('send', () => {
    it('creates one output with full balance', () => {
      const token = makeToken(ALICE.pubKey, 100n);
      const result = token.call('send', {
        sig: ALICE_SIG,
        to: BOB.pubKey,
        outputSatoshis: SATS,
      });
      expect(result.success).toBe(true);
      expect(result.outputs).toHaveLength(1);
      expect(result.outputs[0]!.owner).toBe(BOB.pubKey);
      expect(result.outputs[0]!.balance).toBe(100n);
      expect(result.outputs[0]!.mergeBalance).toBe(0n);
    });
  });

  describe('merge', () => {
    it('rejects the mock-zero prevouts path (W8: that was the solo-merge hole)', () => {
      // INTERPRETER-ONLY. The 72-zero allPrevouts trick is the exploit the
      // companion-parent walk now refuses. Honest two-input Spend is pinned
      // by w8-token-ft-solo-merge-known-broken.test.ts.
      const token = makeToken(ALICE.pubKey, 30n);
      token.setMockPreimageBytes({ hashPrevouts: MOCK_HASH_PREVOUTS });
      const result = token.call('merge', {
        sig: ALICE_SIG,
        otherBalance: 70n,
        allPrevouts: MOCK_PREVOUTS,
        otherParentTx: '00'.repeat(64),
        outputSatoshis: SATS,
      });
      expect(result.success).toBe(false);
    });

    it('rejects merge with negative otherBalance', () => {
      const token = makeToken(ALICE.pubKey, 100n);
      token.setMockPreimageBytes({ hashPrevouts: MOCK_HASH_PREVOUTS });
      const result = token.call('merge', {
        sig: ALICE_SIG,
        otherBalance: -1n,
        allPrevouts: MOCK_PREVOUTS,
        otherParentTx: '00'.repeat(64),
        outputSatoshis: SATS,
      });
      expect(result.success).toBe(false);
    });

    it('rejects merge with tampered allPrevouts (hash mismatch)', () => {
      const token = makeToken(ALICE.pubKey, 30n);
      token.setMockPreimageBytes({ hashPrevouts: MOCK_HASH_PREVOUTS });
      const tamperedPrevouts = 'ff'.repeat(72);
      const result = token.call('merge', {
        sig: ALICE_SIG,
        otherBalance: 70n,
        allPrevouts: tamperedPrevouts,
        otherParentTx: '00'.repeat(64),
        outputSatoshis: SATS,
      });
      expect(result.success).toBe(false);
    });

    it('parses a companion parent whose outCount CompactSize is 0xfd + LE16', () => {
      // 253 outputs force a 3-byte CompactSize. A 1-byte read then treats
      // off+9 as the script marker and lands inside the 8-byte amount.
      const otherPrimary = 70n;
      const otherMerge = 0n;
      const postCodeSepLen = 300;
      const filler = '51'.repeat(postCodeSepLen - 49);
      const tail = ALICE.pubKey + u64le(otherPrimary) + u64le(otherMerge);
      const postCodeSep = filler + tail;
      expect(postCodeSep.length / 2).toBe(postCodeSepLen);
      const companionScript = '61ab' + postCodeSep;
      const scriptCodeHex = compactSizeHex(postCodeSepLen) + postCodeSep;

      const parentHex = buildParentTx(253, companionScript);
      const companionTxid = Buffer.from(hash256(parentHex)).toString('hex');
      const myOutpoint = '11'.repeat(36);
      const companionOutpoint = companionTxid + '00000000';
      const allPrevouts = myOutpoint + companionOutpoint;

      const token = makeToken(ALICE.pubKey, 30n);
      token.setMockPreimageBytes({
        hashPrevouts: hash256(allPrevouts),
        outpoint: hexToBytes(myOutpoint),
        scriptCode: hexToBytes(scriptCodeHex),
      });
      const result = token.call('merge', {
        sig: ALICE_SIG,
        otherBalance: otherPrimary + otherMerge,
        allPrevouts,
        otherParentTx: parentHex,
        outputSatoshis: SATS,
      }, { interpreterOnly: MOCK_SCRIPT_CODE });
      expect(result.success, result.error).toBe(true);
      expect(result.outputs).toHaveLength(1);
      expect(result.outputs[0]!.balance).toBe(30n);
      expect(result.outputs[0]!.mergeBalance).toBe(70n);
    });
  });

  // F-0863: the merge parent-input walker. The single positive row above uses
  // ONE parent input with an EMPTY unlocking script, so the `1n < inCount` and
  // `2n < inCount` cursor advances, the unlocking-script length guard and every
  // companion-identity assert had no row that isolates them. Every row below is
  // derived from one baseline (accepted) by changing exactly ONE thing, so a
  // rejection is attributable to that change and not to a harness fault.
  describe('merge parent-input walker', () => {
    const OTHER_PRIMARY = 70n;
    const OTHER_MERGE = 0n;
    const POST_CODE_SEP_LEN = 300;

    function buildParentTxWithInputs(
      scriptSigLens: number[],
      outCount: number,
      output0ScriptHex: string,
    ): string {
      const version = '01000000';
      const inputs = scriptSigLens
        .map((n) => '00'.repeat(36) + compactSizeHex(n) + '00'.repeat(n) + 'ffffffff')
        .join('');
      const dummyOut = '00'.repeat(8) + '00';
      const out0 = u64le(1n) + compactSizeHex(output0ScriptHex.length / 2) + output0ScriptHex;
      return (
        version +
        compactSizeHex(scriptSigLens.length) +
        inputs +
        compactSizeHex(outCount) +
        out0 +
        dummyOut.repeat(outCount - 1) +
        '00000000'
      );
    }

    interface Case {
      scriptSigLens: number[];
      outCount: number;
      /** flip one byte of the companion's code part (a different tokenId / contract) */
      differentCode: boolean;
      /** replace the companion output-0 script with a 25-byte P2PKH (a non-token UTXO) */
      nonTokenCompanion: boolean;
      companionVout: number;
      /** corrupt the supplied parent AFTER the outpoint was derived from the honest one */
      forgeParent: boolean;
      otherBalanceDelta: bigint;
    }
    const BASE: Case = {
      scriptSigLens: [0],
      outCount: 2,
      differentCode: false,
      nonTokenCompanion: false,
      companionVout: 0,
      forgeParent: false,
      otherBalanceDelta: 0n,
    };

    function runMerge(over: Partial<Case>) {
      const c = { ...BASE, ...over };
      const filler = '51'.repeat(POST_CODE_SEP_LEN - 49);
      const tail = ALICE.pubKey + u64le(OTHER_PRIMARY) + u64le(OTHER_MERGE);
      const postCodeSep = filler + tail;
      expect(postCodeSep.length / 2).toBe(POST_CODE_SEP_LEN);
      // My own scriptCode is always the honest one.
      const scriptCodeHex = compactSizeHex(POST_CODE_SEP_LEN) + postCodeSep;

      let companionBodyHex = postCodeSep;
      if (c.differentCode) {
        // flip the first code byte: 0x51 -> 0x52
        companionBodyHex = '52' + postCodeSep.slice(2);
      }
      let companionScript = '61ab' + companionBodyHex;
      if (c.nonTokenCompanion) companionScript = '76a914' + '11'.repeat(20) + '88ac';

      const honestParentHex = buildParentTxWithInputs(c.scriptSigLens, c.outCount, companionScript);
      const companionTxid = Buffer.from(hash256(honestParentHex)).toString('hex');
      const myOutpoint = '11'.repeat(36);
      const companionOutpoint = companionTxid + u32le(c.companionVout);
      const allPrevouts = myOutpoint + companionOutpoint;

      let parentHex = honestParentHex;
      if (c.forgeParent) {
        // change one byte of output 0's satoshi amount: same shape, different hash
        const idx = parentHex.length - 2 * 4 - 2 * (c.outCount - 1) * 9 - 2 * (companionScript.length / 2) - 2 * 8 - 2 * 3;
        const b = (parseInt(parentHex.slice(idx, idx + 2), 16) ^ 0xff).toString(16).padStart(2, '0');
        parentHex = parentHex.slice(0, idx) + b + parentHex.slice(idx + 2);
        expect(parentHex).not.toBe(honestParentHex);
      }

      const token = makeToken(ALICE.pubKey, 30n);
      token.setMockPreimageBytes({
        hashPrevouts: hash256(allPrevouts),
        outpoint: hexToBytes(myOutpoint),
        scriptCode: hexToBytes(scriptCodeHex),
      });
      return token.call('merge', {
        sig: ALICE_SIG,
        otherBalance: OTHER_PRIMARY + OTHER_MERGE + c.otherBalanceDelta,
        allPrevouts,
        otherParentTx: parentHex,
        outputSatoshis: SATS,
      }, { interpreterOnly: MOCK_SCRIPT_CODE });
    }

    function u32le(n: number): string {
      const buf = Buffer.alloc(4);
      buf.writeUInt32LE(n);
      return buf.toString('hex');
    }

    it('baseline: one parent input, empty unlocking script, is accepted', () => {
      const r = runMerge({});
      expect(r.success, r.error).toBe(true);
      expect(r.outputs[0]!.mergeBalance).toBe(70n);
    });

    it.each([
      ['two inputs, distinct unlocking-script lengths [0, 107]', [0, 107]],
      ['two inputs [107, 0]', [107, 0]],
      ['three inputs [71, 0, 107]', [71, 0, 107]],
      ['three inputs at the upper end of a 1-byte length (252 bytes each)', [252, 252, 252]],
      ['one input at the upper end of a 1-byte length (252 bytes)', [252]],
      ['one input at the lower end of a 0xfd length (253 bytes)', [253]],
      ['a 0xfd length in each cursor advance', [253, 300, 4000]],
      ['a 0xfd length in the middle cursor advance only', [0, 253, 0]],
      ['a 0xfd length in the last cursor advance only', [0, 0, 300]],
      ['one input at the supported upper length (65535 bytes)', [65_535]],
    ] as Array<[string, number[]]>)('accepts a parent with %s', (_name, scriptSigLens) => {
      const r = runMerge({ scriptSigLens });
      expect(r.success, r.error).toBe(true);
      expect(r.outputs).toHaveLength(1);
      expect(r.outputs[0]!.mergeBalance).toBe(70n);
    });

    it.each([
      ['the only input', [65_536]],
      ['the first of two inputs', [65_536, 0]],
      ['the second of two inputs', [0, 65_536]],
      ['the third of three inputs', [0, 0, 65_536]],
    ] as Array<[string, number[]]>)(
      'rejects an unlocking script one past the supported length (65535) in %s',
      (_name, scriptSigLens) => {
        // Baseline accepted with the same shape one byte shorter, so the ONLY
        // change is the length whose 0xfe varint trips `assert(sl <= 253n)`.
        const ok = runMerge({ scriptSigLens: scriptSigLens.map((n) => Math.min(n, 65_535)) });
        expect(ok.success, ok.error).toBe(true);
        const r = runMerge({ scriptSigLens });
        expect(r.success).toBe(false);
      },
    );

    it('a parent cannot hide a FAKE output list inside a >=253-byte unlocking script', () => {
      // A real >=253-byte script has a 0xfd + LE16 varint. A walker that takes
      // the 0xfd byte for the length reads 253 and skips 1 + 253 + 4 bytes,
      // landing INSIDE the script data. The parent's builder controls that
      // data, so it can plant `outCount | amount | varint | forged token
      // script` exactly there and claim any balance for the companion. The
      // contract reads the two length bytes and lands on the real outputs. The
      // mutation half takes that branch out and shows the forged balance is
      // then ACCEPTED, so the rejection is attributable to it.
      const FORGED_PRIMARY = 1_000_000n;
      const filler = '51'.repeat(POST_CODE_SEP_LEN - 49);
      const forgedTail = ALICE.pubKey + u64le(FORGED_PRIMARY) + u64le(0n);
      const forgedBody = filler + forgedTail;
      const forgedScript = '61ab' + forgedBody;
      const forgedOutputs =
        '01' + u64le(1n) + compactSizeHex(forgedScript.length / 2) + forgedScript; // outCount|amount|varint|script
      // walker lands at 5 + 36 + 1 + 253 + 4 = 299; script data starts at 5 + 36 + 3 = 44
      const landing = 299 - 44;
      const scriptSigData = '00'.repeat(landing) + forgedOutputs + '00'.repeat(10);
      const L = scriptSigData.length / 2;
      const p2pkh = '76a914' + '11'.repeat(20) + '88ac';
      const parentHex =
        '01000000' +
        '01' +
        '00'.repeat(36) +
        compactSizeHex(L) + // fd + LE16: the real encoding of a >=253-byte script
        scriptSigData +
        'ffffffff' +
        '01' + u64le(1n) + compactSizeHex(p2pkh.length / 2) + p2pkh +
        '00000000';

      const honestTail = ALICE.pubKey + u64le(OTHER_PRIMARY) + u64le(OTHER_MERGE);
      const scriptCodeHex = compactSizeHex(POST_CODE_SEP_LEN) + filler + honestTail;
      const myOutpoint = '11'.repeat(36);
      const allPrevouts = myOutpoint + Buffer.from(hash256(parentHex)).toString('hex') + '00000000';
      const call = (src: string) => {
        const token = TestContract.fromSource(src, {
          owner: ALICE.pubKey,
          balance: 30n,
          mergeBalance: 0n,
          tokenId: TOKEN_ID,
        });
        token.setMockPreimageBytes({
          hashPrevouts: hash256(allPrevouts),
          outpoint: hexToBytes(myOutpoint),
          scriptCode: hexToBytes(scriptCodeHex),
        });
        return token.call('merge', {
          sig: ALICE_SIG,
          otherBalance: FORGED_PRIMARY,
          allPrevouts,
          otherParentTx: parentHex,
          outputSatoshis: SATS,
        }, { interpreterOnly: MOCK_SCRIPT_CODE });
      };

      const guarded = call(source);
      expect(guarded.success, 'the walk must refuse the forged companion balance').toBe(false);

      const unguarded = source.replaceAll('if (sl === 253n)', 'if (sl === 1253n)');
      expect(unguarded).not.toBe(source);
      const attacked = call(unguarded);
      expect(attacked.success, attacked.error).toBe(true);
      expect(attacked.outputs[0]!.mergeBalance).toBe(FORGED_PRIMARY);
    });

    it('rejects a parent with four inputs (inCount <= 3)', () => {
      const ok = runMerge({ scriptSigLens: [0, 0, 0] });
      expect(ok.success, ok.error).toBe(true);
      expect(runMerge({ scriptSigLens: [0, 0, 0, 0] }).success).toBe(false);
    });

    it('rejects a companion whose code differs by one byte (a different tokenId or contract)', () => {
      expect(runMerge({}).success).toBe(true);
      expect(runMerge({ differentCode: true }).success).toBe(false);
    });

    it('rejects a non-token companion UTXO (P2PKH in output 0)', () => {
      expect(runMerge({}).success).toBe(true);
      expect(runMerge({ nonTokenCompanion: true }).success).toBe(false);
    });

    it('rejects a companion outpoint whose output is not a token', () => {
      // Outputs 1 and 2 of this parent have an empty script.
      expect(runMerge({ outCount: 3 }).success).toBe(true);
      expect(runMerge({ outCount: 3, companionVout: 1 }).success).toBe(false);
      expect(runMerge({ outCount: 3, companionVout: 2 }).success).toBe(false);
    });

    it('rejects a forged otherParentTx whose hash is not the companion txid', () => {
      expect(runMerge({}).success).toBe(true);
      expect(runMerge({ forgeParent: true }).success).toBe(false);
    });

    it('rejects an otherBalance that is not the companion state-tail sum', () => {
      expect(runMerge({}).success).toBe(true);
      expect(runMerge({ otherBalanceDelta: 1n }).success).toBe(false);
    });
  });

  describe('edge cases', () => {
    it('transfer of exact balance succeeds with no change output', () => {
      const token = makeToken(ALICE.pubKey, 100n);
      const result = token.call('transfer', {
        sig: ALICE_SIG,
        to: BOB.pubKey,
        amount: 100n,
        outputSatoshis: SATS,
      });
      expect(result.success).toBe(true);
      expect(result.outputs).toHaveLength(1);
      expect(result.outputs[0]!.balance).toBe(100n);
    });

    it('transfer uses mergeBalance in total', () => {
      const token = TestContract.fromSource(source, {
        owner: ALICE.pubKey,
        balance: 60n,
        mergeBalance: 40n,
        tokenId: TOKEN_ID,
      });
      const result = token.call('transfer', {
        sig: ALICE_SIG,
        to: BOB.pubKey,
        amount: 80n,
        outputSatoshis: SATS,
      });
      expect(result.success).toBe(true);
      expect(result.outputs[0]!.balance).toBe(80n);
      expect(result.outputs[1]!.balance).toBe(20n);
      expect(result.outputs[0]!.mergeBalance).toBe(0n);
      expect(result.outputs[1]!.mergeBalance).toBe(0n);
    });

    it('send uses mergeBalance in total', () => {
      const token = TestContract.fromSource(source, {
        owner: ALICE.pubKey,
        balance: 60n,
        mergeBalance: 40n,
        tokenId: TOKEN_ID,
      });
      const result = token.call('send', {
        sig: ALICE_SIG,
        to: BOB.pubKey,
        outputSatoshis: SATS,
      });
      expect(result.success).toBe(true);
      expect(result.outputs[0]!.balance).toBe(100n);
      expect(result.outputs[0]!.mergeBalance).toBe(0n);
    });
  });
});

// ---------------------------------------------------------------------------
// Paired merge fixture: BOTH input perspectives (F-1152, F-1154, F-1156, F-1157)
// ---------------------------------------------------------------------------
//
// Every merge success above sets the spending input's outpoint to the FIRST of
// the two token prevouts, so the `else` arm of the contract's final
// `if (myOutpoint === firstOutpoint)` (the second input putting the companion
// total in the primary slot and its own total in the secondary slot) never ran.
//
// The pair below is two independent token UTXOs with DISTINCT totals:
//   A: balance 30, mergeBalance 0   (total 30)
//   B: balance 50, mergeBalance 20  (total 70)
// Each one's continuation locking script is derived from ITS OWN state (shared
// code part, then its own 49-byte tail), its parent transaction carries that
// script as output 0, and its outpoint is hash256(parent):0. So the script code
// each side sees differs from the companion's script only in the state tail,
// instead of reusing the companion's body for both sides.
//
// This is the interpreter (mock preimage bytes), not a real spend; see the
// header for where on-chain spendability is covered.

const PAIR_POST_CODE_SEP_LEN = 300;
const PAIR_CODE_FILLER = '51'.repeat(PAIR_POST_CODE_SEP_LEN - 49);

function pairTail(primary: bigint, merge: bigint): string {
  return ALICE.pubKey + u64le(primary) + u64le(merge);
}

/** The continuation locking script for a token UTXO in state (primary, merge). */
function pairLockingScript(primary: bigint, merge: bigint, codeFiller = PAIR_CODE_FILLER): string {
  return '61ab' + codeFiller + pairTail(primary, merge);
}

/** BIP-143 scriptCode (CompactSize + body after the OP_CODESEPARATOR) of that UTXO. */
function pairScriptCode(primary: bigint, merge: bigint): string {
  return compactSizeHex(PAIR_POST_CODE_SEP_LEN) + PAIR_CODE_FILLER + pairTail(primary, merge);
}

interface PairSide {
  primary: bigint;
  merge: bigint;
}

const PAIR_A: PairSide = { primary: 30n, merge: 0n };
const PAIR_B: PairSide = { primary: 50n, merge: 20n };
const total = (s: PairSide) => s.primary + s.merge;

interface PairOverrides {
  /** the companion's code part differs from mine (a different token contract) */
  companionCodeFiller?: string;
  sig?: string;
  outputSatoshis?: bigint;
  /** the contract source to run (default: the shipped one) */
  src?: string;
}

/**
 * Run merge from `me`'s perspective against `other` as the companion. `meFirst`
 * says whether my outpoint is first in allPrevouts. Both parents are built
 * independently from their own state.
 */
function runPairMerge(me: PairSide, other: PairSide, meFirst: boolean, over: PairOverrides = {}) {
  const myParent = buildParentTx(2, pairLockingScript(me.primary, me.merge));
  const otherParent = buildParentTx(
    2,
    pairLockingScript(other.primary, other.merge, over.companionCodeFiller),
  );
  const myOutpoint = Buffer.from(hash256(myParent)).toString('hex') + '00000000';
  const otherOutpoint = Buffer.from(hash256(otherParent)).toString('hex') + '00000000';
  const allPrevouts = meFirst ? myOutpoint + otherOutpoint : otherOutpoint + myOutpoint;

  const token = TestContract.fromSource(over.src ?? source, {
    owner: ALICE.pubKey,
    balance: me.primary,
    mergeBalance: me.merge,
    tokenId: TOKEN_ID,
  });
  token.setMockPreimageBytes({
    hashPrevouts: hash256(allPrevouts),
    outpoint: hexToBytes(myOutpoint),
    scriptCode: hexToBytes(pairScriptCode(me.primary, me.merge)),
  });
  return token.call('merge', {
    sig: over.sig ?? ALICE_SIG,
    otherBalance: total(other),
    allPrevouts,
    otherParentTx: otherParent,
    outputSatoshis: over.outputSatoshis ?? SATS,
  }, { interpreterOnly: MOCK_SCRIPT_CODE });
}

describe('merge from both input perspectives (F-1152)', () => {
  it('the two fixture sides have distinct totals and distinct state tails', () => {
    expect(total(PAIR_A)).not.toBe(total(PAIR_B));
    expect(pairScriptCode(PAIR_A.primary, PAIR_A.merge)).not.toBe(pairScriptCode(PAIR_B.primary, PAIR_B.merge));
  });

  it('the first-input and second-input perspectives yield the identical ordered continuation tuple', () => {
    // A is first in allPrevouts, B is second; the same prevout list both times.
    const fromFirst = runPairMerge(PAIR_A, PAIR_B, true);
    const fromSecond = runPairMerge(PAIR_B, PAIR_A, false);
    expect(fromFirst.success, fromFirst.error).toBe(true);
    expect(fromSecond.success, fromSecond.error).toBe(true);
    expect(fromFirst.outputs).toHaveLength(1);
    expect(fromSecond.outputs).toHaveLength(1);

    const tuple = (r: typeof fromFirst) => [r.outputs[0]!.owner, r.outputs[0]!.balance, r.outputs[0]!.mergeBalance];
    // The first input's total goes in the primary slot, the second's in the
    // secondary slot, whichever input is the one spending.
    expect(tuple(fromFirst)).toEqual([ALICE.pubKey, total(PAIR_A), total(PAIR_B)]);
    expect(tuple(fromSecond)).toEqual(tuple(fromFirst));
  });

  it('the swapped assignment (B first, A second) yields the swapped, but again identical, tuple', () => {
    const fromFirst = runPairMerge(PAIR_B, PAIR_A, true);
    const fromSecond = runPairMerge(PAIR_A, PAIR_B, false);
    expect(fromFirst.success, fromFirst.error).toBe(true);
    expect(fromSecond.success, fromSecond.error).toBe(true);
    const tuple = (r: typeof fromFirst) => [r.outputs[0]!.balance, r.outputs[0]!.mergeBalance];
    expect(tuple(fromFirst)).toEqual([total(PAIR_B), total(PAIR_A)]);
    expect(tuple(fromSecond)).toEqual(tuple(fromFirst));
  });
});

describe('merge companion identity is derived independently (F-1154)', () => {
  const CODE_PREFIX_GUARD =
    'assert(substr(myBody, 0n, len(myBody) - 49n) === substr(companionBody, 0n, len(companionBody) - 49n));';
  // A different token contract: one code byte of the shared body differs.
  const OTHER_CODE_FILLER = '52' + PAIR_CODE_FILLER.slice(2);

  it('the two continuation scripts are derived independently and agree only on the code part', () => {
    const scriptA = pairLockingScript(PAIR_A.primary, PAIR_A.merge);
    const scriptB = pairLockingScript(PAIR_B.primary, PAIR_B.merge);
    expect(scriptA).not.toBe(scriptB);
    // Same code part (everything before the 49-byte tail), different state tails.
    expect(scriptA.slice(0, -98)).toBe(scriptB.slice(0, -98));
    expect(scriptA.slice(-98)).not.toBe(scriptB.slice(-98));
  });

  it('a valid same-token baseline reaches an output from either side', () => {
    expect(runPairMerge(PAIR_A, PAIR_B, true).success).toBe(true);
    expect(runPairMerge(PAIR_B, PAIR_A, false).success).toBe(true);
  });

  it('rejects a companion whose code part differs by one byte, and only the code-prefix guard does it', () => {
    const rejected = runPairMerge(PAIR_A, PAIR_B, true, { companionCodeFiller: OTHER_CODE_FILLER });
    expect(rejected.success).toBe(false);
    const rejectedSecond = runPairMerge(PAIR_B, PAIR_A, false, { companionCodeFiller: OTHER_CODE_FILLER });
    expect(rejectedSecond.success).toBe(false);

    // The interpreter reports a bare "assert failed", so attribute the rejection
    // by stripping exactly that one assertion from the contract: the same inputs
    // are then accepted, so nothing else was refusing them.
    expect(source).toContain(CODE_PREFIX_GUARD);
    const stripped = source.replace(CODE_PREFIX_GUARD, '');
    const accepted = runPairMerge(PAIR_A, PAIR_B, true, { companionCodeFiller: OTHER_CODE_FILLER, src: stripped });
    expect(accepted.success, accepted.error).toBe(true);
    const acceptedSecond = runPairMerge(PAIR_B, PAIR_A, false, { companionCodeFiller: OTHER_CODE_FILLER, src: stripped });
    expect(acceptedSecond.success, acceptedSecond.error).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// Per-method guards on the shipped contract: owner authorization (F-1156)
// ---------------------------------------------------------------------------
//
// TestContract's checkSig is a real ECDSA verification over a fixed test
// message, so a signature made by the wrong key is genuinely refused here
// (the Java and Ruby suites run a mock that cannot tell the signers apart).

type GuardedMethod = 'transfer' | 'send' | 'merge';
const GUARDED_METHODS: GuardedMethod[] = ['transfer', 'send', 'merge'];

/** One otherwise-valid call of `method`; only sig / outputSatoshis / src vary. */
function runGuardedMethod(
  method: GuardedMethod,
  over: { sig?: string; outputSatoshis?: bigint; src?: string } = {},
) {
  if (method === 'merge') {
    return runPairMerge(PAIR_A, PAIR_B, true, over);
  }
  const token = TestContract.fromSource(over.src ?? source, {
    owner: ALICE.pubKey,
    balance: 100n,
    mergeBalance: 0n,
    tokenId: TOKEN_ID,
  });
  if (method === 'transfer') {
    return token.call('transfer', {
      sig: over.sig ?? ALICE_SIG,
      to: BOB.pubKey,
      amount: 30n,
      outputSatoshis: over.outputSatoshis ?? SATS,
    });
  }
  return token.call('send', {
    sig: over.sig ?? ALICE_SIG,
    to: BOB.pubKey,
    outputSatoshis: over.outputSatoshis ?? SATS,
  });
}

describe('owner authorization on every method (F-1156)', () => {
  const OWNER_CHECK = 'assert(checkSig(sig, this.owner));';
  const NON_OWNER_SIG = signTestMessage(BOB.privKey);

  it('the non-owner signature is a well-formed signature by a different key', () => {
    expect(NON_OWNER_SIG).not.toBe(ALICE_SIG);
  });

  it.each(GUARDED_METHODS)('%s accepts the owner and rejects a non-owner signature', (method) => {
    const control = runGuardedMethod(method);
    expect(control.success, control.error).toBe(true);
    expect(control.outputs.length).toBeGreaterThan(0);

    const rejected = runGuardedMethod(method, { sig: NON_OWNER_SIG });
    expect(rejected.success).toBe(false);

    // The interpreter reports a bare "assert failed". Attribute the rejection to
    // the owner check by removing exactly that assertion: the same non-owner
    // call is then accepted, so nothing else was refusing it.
    expect(source).toContain(OWNER_CHECK);
    const stripped = source.replaceAll(OWNER_CHECK, '');
    const accepted = runGuardedMethod(method, { sig: NON_OWNER_SIG, src: stripped });
    expect(accepted.success, accepted.error).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// Output funding guard: outputSatoshis >= 1 (F-1157)
// ---------------------------------------------------------------------------
//
// The zero-transfer cases above set the token `amount` to zero while keeping the
// funding positive. These vary ONLY outputSatoshis on an otherwise valid call of
// each method, and check the satoshis on the accepted control's output.

describe('output funding guard on every method (F-1157)', () => {
  const FUNDING_GUARD = 'assert(outputSatoshis >= 1n);';

  it.each(GUARDED_METHODS)('%s accepts one satoshi and rejects zero and negative funding', (method) => {
    const control = runGuardedMethod(method, { outputSatoshis: 1n });
    expect(control.success, control.error).toBe(true);
    expect(control.outputs.length).toBeGreaterThan(0);
    for (const out of control.outputs) expect(out.satoshis).toBe(1n);

    expect(runGuardedMethod(method, { outputSatoshis: 0n }).success).toBe(false);
    expect(runGuardedMethod(method, { outputSatoshis: -1n }).success).toBe(false);

    // Attribute the rejection to the funding guard: with exactly that assertion
    // removed, the same zero-funded call is accepted.
    expect(source).toContain(FUNDING_GUARD);
    const stripped = source.replaceAll(FUNDING_GUARD, '');
    const accepted = runGuardedMethod(method, { outputSatoshis: 0n, src: stripped });
    expect(accepted.success, accepted.error).toBe(true);
  });
});
