/**
 * F-0045 — off-chain Rabin verifiers given a NEGATIVE signature.
 *
 * `rabinVerify` (runar-testing) and `verifyRabinSig` (runar-lang/runtime) take
 * the signature as a bigint and checked only `sig >= n`. Since (-s)^2 = s^2,
 * `-s` verified off-chain. On chain a RabinSig bigint is pushed as a Script
 * number (`abi-type-encoding.ts`: RabinSig -> 'scriptnum'), and the F-144
 * normalization (`<0x00> OP_CAT OP_BIN2NUM`) reads those sign-magnitude
 * bytes as an UNSIGNED integer — so `-s` means a different, large value and
 * the spend is refused.
 *
 * The reference is the script, not "negative = reject": a negative bigint
 * whose Script-number bytes happen to be the unsigned encoding of an honest
 * signature IS accepted on chain (the "alias" case below). The off-chain
 * verifiers therefore mirror the script exactly, as the TestContract
 * interpreter already does: a negative sig is read as the unsigned value of
 * its Script-number bytes, then the usual `sig < n` gate and equation apply.
 *
 * Oracle: @bsv/sdk's production `Spend` under consensus flags
 * (`runStatelessSigned`), fed the exact bytes the SDK emits for the bigint.
 *
 * What this proves: for -sig, -(n-sig), an alias negative and the honest
 * roots, `rabinVerify`, `runar-lang/runtime` `verifyRabinSig` and the
 * TestContract interpreter return the verdict real Spend returns.
 * What it does NOT prove: the Java `MockCrypto` verifier (covered by
 * RabinPaddingBoundTest in packages/runar-java), or negative MODULUS
 * handling (both TS verifiers still answer false for n <= 0; see the F-0045
 * report).
 */
import { describe, it, expect } from 'vitest';
import { verifyRabinSig as runtimeVerifyRabinSig } from 'runar-lang/runtime';
import { runStatelessSigned } from '../oracle/real-crypto-execution.js';
import { TestContract } from '../test-contract.js';
import { encodeScriptNumber, bytesToHex } from '../vm/utils.js';
import { rabinSign, rabinVerify, RABIN_TEST_KEY } from '../crypto/rabin.js';

const SOURCE = `
import { SmartContract, assert, ByteString, RabinSig, RabinPubKey, verifyRabinSig } from 'runar-lang';

class RabinNeg extends SmartContract {
  readonly pk: RabinPubKey;

  constructor(pk: RabinPubKey) {
    super(pk);
    this.pk = pk;
  }

  public check(msg: ByteString, sig: RabinSig, padding: ByteString) {
    assert(verifyRabinSig(msg, sig, padding, this.pk));
  }
}
`;

const N = RABIN_TEST_KEY.n;

function priceMsg(price: bigint): Uint8Array {
  const out = new Uint8Array(8);
  let v = price;
  for (let i = 0; i < 8; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function rawLE(v: bigint): Uint8Array {
  const out: number[] = [];
  let x = v;
  while (x > 0n) {
    out.push(Number(x & 0xffn));
    x >>= 8n;
  }
  return new Uint8Array(out);
}

/** Real Spend + interpreter verdict for a RabinSig bigint pushed as the SDK pushes it. */
function chain(msg: Uint8Array, sig: bigint, padding: Uint8Array) {
  const r = runStatelessSigned({
    source: SOURCE,
    fileName: 'RabinNeg.runar.ts',
    method: 'check',
    args: [msg, encodeScriptNumber(sig), padding],
    constructorArgs: { pk: N },
  });
  let interp: boolean;
  try {
    interp = TestContract.fromSource(SOURCE, { pk: N }, 'RabinNeg.runar.ts').call('check', {
      msg,
      sig,
      padding,
    }).success;
  } catch {
    interp = false;
  }
  return { vm: r.vmAccepted, interp, err: r.vmError };
}

function offChain(msg: Uint8Array, sig: bigint, padding: Uint8Array) {
  return {
    rabinVerify: rabinVerify(msg, sig, padding, N),
    runtime: runtimeVerifyRabinSig(bytesToHex(msg) as never, sig as never, bytesToHex(padding) as never, N as never),
  };
}

// An honest signature u whose minimal unsigned LE encoding ends in a byte
// >= 0x81: then a = -(u - 2^(8L-1)) is a NEGATIVE bigint whose Script-number
// bytes are exactly rawLE(u), so the chain reads it as u and accepts.
function findAliasCase() {
  for (let price = 1n; price < 2000n; price++) {
    const msg = priceMsg(price);
    const { sig, padding } = rabinSign(msg, RABIN_TEST_KEY);
    for (const u of [sig, N - sig]) {
      const raw = rawLE(u);
      if (raw[raw.length - 1]! >= 0x81) {
        const alias = -(u - (1n << BigInt(8 * raw.length - 1)));
        return { msg, u, padding: rawLE(padding), alias };
      }
    }
  }
  throw new Error('no alias-shaped honest signature found');
}

describe('F-0045: off-chain Rabin verifiers match the script on negative signatures', () => {
  const msg = priceMsg(50004n);
  const { sig, padding: padBN } = rabinSign(msg, RABIN_TEST_KEY);
  const padding = rawLE(padBN);

  const cases: Array<[string, bigint]> = [
    ['honest sig', sig],
    ['second root n - sig', N - sig],
    ['-sig', -sig],
    ['-(n - sig)', -(N - sig)],
    ['sig + n', sig + N],
  ];

  for (const [name, s] of cases) {
    it(`${name}: rabinVerify, runtime verifyRabinSig and the interpreter agree with real Spend`, () => {
      const c = chain(msg, s, padding);
      const o = offChain(msg, s, padding);
      expect({ ...o, interp: c.interp }, `Spend=${c.vm} (${c.err ?? 'ok'})`).toEqual({
        rabinVerify: c.vm,
        runtime: c.vm,
        interp: c.vm,
      });
    });
  }

  it('the adversarial cases are the ones the chain refuses (guards the oracle itself)', () => {
    expect(chain(msg, sig, padding).vm).toBe(true);
    expect(chain(msg, -sig, padding).vm).toBe(false);
    expect(chain(msg, -(N - sig), padding).vm).toBe(false);
  });

  it('alias: a negative bigint whose Script-number bytes encode an honest sig is accepted on chain and off-chain', () => {
    const a = findAliasCase();
    expect(bytesToHex(encodeScriptNumber(a.alias))).toBe(bytesToHex(rawLE(a.u)));
    const c = chain(a.msg, a.alias, a.padding);
    expect(c.vm, `Spend refused the alias: ${c.err}`).toBe(true);
    expect(c.interp).toBe(true);
    expect(offChain(a.msg, a.alias, a.padding)).toEqual({ rabinVerify: true, runtime: true });
  });
});
