/**
 * F-1182 — no test executed an extreme preimage through the compiled
 * extractors and the on-chain checkPreimage binding.
 *
 * All twelve preimage extractors use fixed offsets for the first 104 bytes and
 * END-relative offsets for the 52-byte tail, so none of them parses the
 * scriptCode CompactSize. The cases that make that matter had no test: a
 * scriptCode over 65,535 bytes (CompactSize 0xfe + LE32, a 5-byte prefix), an
 * amount at or above 2^32, a non-final nSequence and a timestamp-domain
 * nLockTime, all at once.
 *
 * This runs the COMPILED script through `@bsv/sdk`'s Spend (version 1, the
 * strict set) against a genuine BIP-143 preimage:
 *
 *   - ExtChecked asserts checkPreimage(p) and then that extractAmount,
 *     extractSequence and extractLocktime return the values the spend really
 *     carries (amount 2^32 + 12345, nSequence 0xfffffffe, nLockTime 500000001).
 *   - The locking script is padded after the checkPreimage prologue so its
 *     scriptCode is over 70,000 bytes. Padding is stack-neutral (push, OP_DROP).
 *
 * Proves: the honest spend is accepted; the extractors are not fooled by the
 * 0xfe prefix or truncated to 32 bits (declaring only the low 32 bits of the
 * amount is rejected); and flipping preimage byte 104, the scriptCode
 * CompactSize marker, from 0xfe to 0xfd is rejected.
 *
 * Does not prove: that the byte-104 rejection is specific to the marker. The
 * binding verifies the pushed preimage against the real transaction, so any
 * single-byte change is refused by it; the case pins that the pushed preimage
 * is not trusted on its own length marker. Does not run on a node, does not
 * cover the 0x42 / 0xC1 / 0xC2 sighash-type blobs, and does not add the
 * Go / Java hashSequence unit tests the finding also names (those stay open).
 */
import { describe, it, expect } from 'vitest';
import { compile, CHECK_PREIMAGE_BINDING_HEX } from 'runar-compiler';
import { LockingScript, UnlockingScript, TransactionSignature } from '@bsv/sdk';
import { newConsensusSpend, CONSENSUS_SPEND_CONTEXT } from '../consensus-spend.js';
import { encodeScriptNumber } from '../vm/utils.js';
import { afterPreimageChecks } from './helpers/after-preimage-checks.js';

const SCOPE = TransactionSignature.SIGHASH_ALL | TransactionSignature.SIGHASH_FORKID;

const SOURCE = `import { SmartContract, assert, SigHashPreimage, checkPreimage, extractAmount, extractSequence, extractLocktime } from 'runar-lang';

export class ExtChecked extends SmartContract {
  constructor() { super(); }
  public go(amount: bigint, sequence: bigint, locktime: bigint, p: SigHashPreimage) {
    assert(checkPreimage(p));
    assert(extractAmount(p) === amount);
    assert(extractSequence(p) === sequence);
    assert(extractLocktime(p) === locktime);
  }
}
`;

const AMOUNT = 2n ** 32n + 12345n;
const SEQUENCE = 0xfffffffe;
const LOCKTIME = 500_000_001;

const hex = (b: Uint8Array | number[]) => Buffer.from(b as Uint8Array).toString('hex');

function pushData(bytes: Uint8Array): string {
  const h = hex(bytes);
  const n = bytes.length;
  if (n === 0) return '00';
  if (n < 0x4c) return n.toString(16).padStart(2, '0') + h;
  if (n <= 0xff) return '4c' + n.toString(16).padStart(2, '0') + h;
  const le = (v: number, w: number) => Buffer.from(Array.from({ length: w }, (_, i) => (v >>> (8 * i)) & 0xff)).toString('hex');
  if (n <= 0xffff) return '4d' + le(n, 2) + h;
  return '4e' + le(n, 4) + h;
}

function pushNum(n: bigint): string {
  const b = encodeScriptNumber(n);
  if (b.length === 0) return '00';
  if (b.length === 1 && b[0]! >= 1 && b[0]! <= 16) return (0x50 + b[0]!).toString(16);
  if (b.length === 1 && b[0] === 0x81) return '4f';
  return pushData(b);
}

/** `<35000 zero bytes> OP_DROP` twice: 70,000+ bytes of stack-neutral padding. */
const PADDING = ('4d' + 'b888' + '00'.repeat(35_000) + '75').repeat(2);

const compiled = compile(SOURCE, { fileName: 'ExtChecked.runar.ts' });
if (!compiled.success || !compiled.scriptHex) {
  throw new Error(compiled.diagnostics.filter((d) => d.severity === 'error').map((d) => d.message).join('; '));
}
const HEAD = '76ab' + CHECK_PREIMAGE_BINDING_HEX + '69';
const TAIL = afterPreimageChecks(compiled.scriptHex, ['76ab']);
const LOCKING_HEX = HEAD + PADDING + TAIL;

const CTX = {
  ...CONSENSUS_SPEND_CONTEXT,
  sourceSatoshis: Number(AMOUNT),
  inputSequence: SEQUENCE,
  lockTime: LOCKTIME,
  otherInputs: [] as never[],
  outputs: [] as never[],
};

/** The genuine BIP-143 preimage of the spend: scriptCode = locking script from offset 2 (after OP_CODESEPARATOR). */
function honestPreimage(): Uint8Array {
  const subscript = LockingScript.fromHex(LOCKING_HEX.slice(2 * 2));
  return Uint8Array.from(TransactionSignature.formatBytes({ ...CTX, subscript, scope: SCOPE }) as unknown as number[]);
}

function spend(preimage: Uint8Array, amount: bigint = AMOUNT): { ok: boolean; err?: string } {
  const unlocking = pushNum(amount) + pushNum(BigInt(SEQUENCE)) + pushNum(BigInt(LOCKTIME)) + pushData(preimage);
  const s = newConsensusSpend({
    ...CTX,
    lockingScript: LockingScript.fromHex(LOCKING_HEX),
    unlockingScript: UnlockingScript.fromHex(unlocking),
  });
  try {
    return { ok: s.validate() };
  } catch (e) {
    return { ok: false, err: e instanceof Error ? e.message : String(e) };
  }
}

describe('F-1182: a scriptCode over 65,535 bytes and an amount at or above 2^32', () => {
  it('the fixture really has a CompactSize 0xfe scriptCode and a 64-bit amount', () => {
    const p = honestPreimage();
    expect(LOCKING_HEX.length / 2 - 2).toBeGreaterThan(70_000);
    expect(p[104]).toBe(0xfe);
    expect(AMOUNT).toBeGreaterThan(0xffffffffn);
  });

  it('accepts the honest spend: the extractors return the true amount, nSequence and nLockTime', () => {
    const r = spend(honestPreimage());
    expect(r.err, r.err).toBeUndefined();
    expect(r.ok).toBe(true);
  });

  it('rejects declaring only the low 32 bits of the amount (the extractor does not truncate)', () => {
    const r = spend(honestPreimage(), AMOUNT & 0xffffffffn);
    expect(r.ok).toBe(false);
  });

  it('rejects the preimage once byte 104, the scriptCode CompactSize marker, is flipped from 0xfe to 0xfd', () => {
    const p = honestPreimage();
    expect(spend(p).ok).toBe(true); // the control: same call, byte intact
    const flipped = Uint8Array.from(p);
    expect(flipped[104]).toBe(0xfe);
    flipped[104] = 0xfd;
    expect(spend(flipped).ok).toBe(false);
  });
});
