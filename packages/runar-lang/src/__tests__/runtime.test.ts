import { describe, it, expect } from 'vitest';
import {
  // Crypto
  sha256,
  hash256,
  hash160,
  ripemd160,
  // Signature verification
  checkSig,
  checkMultiSig,
  // Byte operations
  len,
  cat,
  substr,
  left,
  right,
  split,
  reverseBytes,
  // Conversion
  num2bin,
  bin2num,
  int2str,
  // Math
  abs,
  min,
  max,
  within,
  safediv,
  safemod,
  clamp,
  sign,
  pow,
  mulDiv,
  percentOf,
  sqrt,
  gcd,
  divmod,
  log2,
  bool,
  // EC
  ecAdd,
  ecMul,
  ecMulGen,
  ecNegate,
  ecOnCurve,
  ecModReduce,
  ecEncodeCompressed,
  ecMakePoint,
  ecPointX,
  ecPointY,
  // Mocks
  checkPreimage,
  extractAmount,
  extractVersion,
  extractLocktime,
  extractSigHashType,
  extractOutputHash,
  extractOutputs,
  // Post-quantum
  verifyWOTS,
  verifySLHDSA_SHA2_128s,
  // Rabin
  verifyRabinSig,
  // Types & constructors
  toByteString,
  PubKey,
  Sig,
  SigHashPreimage,
  // Constants
  EC_G,
  EC_P,
  EC_N,
  // Base classes
  SmartContract,
  StatefulSmartContract,
} from '../runtime/index.js';

// Test-only helpers for the F-155 Rabin padding-bound vectors below. These
// mirror the byte<->bigint interpretation `verifyRabinSig` itself uses
// (unsigned little-endian), so the vectors line up with what the function
// actually computes.
function hexToUnsignedLE(hex: string): bigint {
  let result = 0n;
  for (let i = 0; i < hex.length; i += 2) {
    result += BigInt(parseInt(hex.slice(i, i + 2), 16)) << BigInt((i / 2) * 8);
  }
  return result;
}

function leBigIntToHex(value: bigint): string {
  if (value === 0n) return '00';
  const bytes: number[] = [];
  let v = value;
  while (v > 0n) {
    bytes.push(Number(v & 0xffn));
    v >>= 8n;
  }
  return bytes.map((b) => b.toString(16).padStart(2, '0')).join('');
}

describe('runtime builtins', () => {
  // ---- Crypto hashes ----

  describe('crypto hashes', () => {
    it('sha256 of empty string', () => {
      const result = sha256(toByteString(''));
      expect(result).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
    });

    it('hash256 (double sha256) of empty string', () => {
      const result = hash256(toByteString(''));
      // sha256(sha256('')) = sha256(e3b0c4...)
      expect(result).toHaveLength(64);
    });

    it('hash160 of empty string', () => {
      const result = hash160(toByteString(''));
      expect(result).toHaveLength(40); // 20 bytes
    });

    it('ripemd160 of empty string', () => {
      const result = ripemd160(toByteString(''));
      expect(result).toHaveLength(40);
    });

    it('sha256 of known data', () => {
      // SHA-256("abc") where "abc" = 616263
      const result = sha256(toByteString('616263'));
      expect(result).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    });
  });

  // ---- Signature verification (real ECDSA) ----

  describe('signature verification (real ECDSA)', () => {
    // ALICE's test key: real signature over the fixed test message
    const ALICE_PUB = '03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd';
    const ALICE_SIG = '3045022100e2aa1265ce57f54b981ffc6a5f3d229e908d7772fceb75a50c8c2d6076313df00220607dbca2f9f695438b49eefea4e445664c740163af8b62b1373f87d50eb64417';

    it('checkSig returns true for valid signature', () => {
      expect(checkSig(Sig(ALICE_SIG), PubKey(ALICE_PUB))).toBe(true);
    });

    it('checkSig returns false for wrong key', () => {
      const WRONG_PUB = '03d6bfe100d1600c0d8f769501676fc74c3809500bd131c8a549f88cf616c21f35';
      expect(checkSig(Sig(ALICE_SIG), PubKey(WRONG_PUB))).toBe(false);
    });

    it('checkMultiSig returns true for empty arrays', () => {
      expect(checkMultiSig([], [])).toBe(true);
    });
  });

  // ---- Byte operations ----

  describe('byte operations', () => {
    it('len counts bytes', () => {
      expect(len(toByteString('aabb'))).toBe(2n);
      expect(len(toByteString(''))).toBe(0n);
      expect(len(toByteString('aabbccdd'))).toBe(4n);
    });

    it('cat concatenates', () => {
      expect(cat(toByteString('aa'), toByteString('bb'))).toBe('aabb');
    });

    it('substr extracts', () => {
      expect(substr(toByteString('aabbccdd'), 1n, 2n)).toBe('bbcc');
    });

    it('left takes prefix bytes', () => {
      expect(left(toByteString('aabbccdd'), 2n)).toBe('aabb');
    });

    it('right takes suffix bytes', () => {
      expect(right(toByteString('aabbccdd'), 2n)).toBe('ccdd');
    });

    it('split binds the RIGHT half; left binds the other side of the same cut', () => {
      // `split` is single-valued. Rúnar has no tuple type and no surface parser
      // accepts array destructuring, so the pair this used to return was
      // unnameable from contract source and disagreed with every typechecker.
      // Asserting BOTH halves is what makes the row able to fail: a `split`
      // that returned the left half would still look like a plausible
      // single-valued function.
      expect(split(toByteString('aabbccdd'), 2n)).toBe('ccdd');
      expect(left(toByteString('aabbccdd'), 2n)).toBe('aabb');
    });

    it('reverseBytes', () => {
      expect(reverseBytes(toByteString('aabbccdd'))).toBe('ddccbbaa');
    });
  });

  // ---- Conversion ----

  describe('conversion', () => {
    it('num2bin / bin2num round-trip', () => {
      const encoded = num2bin(42n, 4n);
      expect(bin2num(encoded)).toBe(42n);
    });

    it('num2bin negative round-trip', () => {
      const encoded = num2bin(-7n, 4n);
      expect(bin2num(encoded)).toBe(-7n);
    });

    it('num2bin zero', () => {
      const encoded = num2bin(0n, 4n);
      expect(encoded).toBe('00000000');
      expect(bin2num(encoded)).toBe(0n);
    });

    it('int2str is alias for num2bin', () => {
      expect(int2str(42n, 4n)).toBe(num2bin(42n, 4n));
    });
  });

  // ---- Math ----

  describe('math', () => {
    it('abs', () => {
      expect(abs(-5n)).toBe(5n);
      expect(abs(5n)).toBe(5n);
      expect(abs(0n)).toBe(0n);
    });

    it('min / max', () => {
      expect(min(3n, 7n)).toBe(3n);
      expect(max(3n, 7n)).toBe(7n);
    });

    it('within', () => {
      expect(within(5n, 3n, 7n)).toBe(true);
      expect(within(7n, 3n, 7n)).toBe(false); // exclusive upper
      expect(within(2n, 3n, 7n)).toBe(false);
    });

    it('safediv / safemod', () => {
      expect(safediv(10n, 3n)).toBe(3n);
      expect(safemod(10n, 3n)).toBe(1n);
      expect(() => safediv(1n, 0n)).toThrow('division by zero');
      expect(() => safemod(1n, 0n)).toThrow('division by zero');
    });

    it('clamp', () => {
      expect(clamp(5n, 0n, 10n)).toBe(5n);
      expect(clamp(-1n, 0n, 10n)).toBe(0n);
      expect(clamp(11n, 0n, 10n)).toBe(10n);
    });

    it('sign', () => {
      expect(sign(42n)).toBe(1n);
      expect(sign(-42n)).toBe(-1n);
      expect(sign(0n)).toBe(0n);
    });

    it('pow', () => {
      expect(pow(2n, 10n)).toBe(1024n);
      expect(pow(3n, 0n)).toBe(1n);
    });

    it('mulDiv', () => {
      expect(mulDiv(100n, 3n, 4n)).toBe(75n);
    });

    it('percentOf', () => {
      expect(percentOf(1000n, 500n)).toBe(50n); // 5% of 1000
    });

    it('sqrt', () => {
      expect(sqrt(16n)).toBe(4n);
      expect(sqrt(0n)).toBe(0n);
      expect(sqrt(15n)).toBe(3n); // floor
    });

    it('gcd', () => {
      expect(gcd(12n, 8n)).toBe(4n);
      expect(gcd(7n, 13n)).toBe(1n);
    });

    it('divmod', () => {
      expect(divmod(10n, 3n)).toBe(3n);
    });

    it('log2', () => {
      expect(log2(1n)).toBe(0n);
      expect(log2(8n)).toBe(3n);
      expect(log2(1024n)).toBe(10n);
    });

    it('bool', () => {
      expect(bool(0n)).toBe(false);
      expect(bool(1n)).toBe(true);
      expect(bool(-1n)).toBe(true);
    });
  });

  // ---- Mocks ----

  describe('preimage mocks', () => {
    const pre = SigHashPreimage('00');

    it('checkPreimage returns true', () => {
      expect(checkPreimage(pre)).toBe(true);
    });

    it('extractAmount returns 10000', () => {
      expect(extractAmount(pre)).toBe(10000n);
    });

    it('extractVersion returns 1', () => {
      expect(extractVersion(pre)).toBe(1n);
    });

    it('extractLocktime returns 0', () => {
      expect(extractLocktime(pre)).toBe(0n);
    });

    it('extractSigHashType returns 0x41', () => {
      expect(extractSigHashType(pre)).toBe(0x41n);
    });
  });

  // N-245: extractOutputHash must return the preimage's actual hashOutputs
  // field, not the leading 32 bytes (which cover nVersion + most of
  // hashPrevouts in a real BIP-143 preimage).
  describe('extractOutputHash (N-245)', () => {
    // Builds a syntactically valid BIP-143 preimage with a zero-length
    // scriptCode, so every field lands at its fixed offset:
    //   version(4) hashPrevouts(32) hashSequence(32) outpoint(36)
    //   scriptCodeLen(1=0x00) amount(8) sequence(4) hashOutputs(32)
    //   locktime(4) sighashType(4)
    function buildPreimageHex(hashPrevoutsByte: string, hashOutputsByte: string): string {
      const version = '01000000';
      const hashPrevouts = hashPrevoutsByte.repeat(32);
      const hashSequence = '00'.repeat(32);
      const outpoint = '00'.repeat(36);
      const scriptCodeLen = '00';
      const amount = '1027000000000000'; // 10000 satoshis, LE int64
      const sequence = 'feffffff';
      const hashOutputs = hashOutputsByte.repeat(32);
      const locktime = '00000000';
      const sighashType = '41000000';
      return (
        version + hashPrevouts + hashSequence + outpoint + scriptCodeLen +
        amount + sequence + hashOutputs + locktime + sighashType
      );
    }

    it('returns hashOutputs, not the leading bytes of the preimage', () => {
      const preimage = SigHashPreimage(buildPreimageHex('aa', 'bb'));
      const result = extractOutputHash(preimage);
      // The bug: echoing the first 32 bytes returns version + most of
      // hashPrevouts (all 'aa' after the version bytes), not hashOutputs.
      expect(result).toBe('bb'.repeat(32));
      expect(result).not.toBe('aa'.repeat(32));
    });

    it('extractOutputs (alias) agrees with extractOutputHash', () => {
      const preimage = SigHashPreimage(buildPreimageHex('cc', 'dd'));
      expect(extractOutputs(preimage)).toBe(extractOutputHash(preimage));
      expect(extractOutputHash(preimage)).toBe('dd'.repeat(32));
    });
  });

  // ---- Post-quantum / Rabin mocks ----

  describe('verification mocks', () => {
    // F-0010: these two asserted `true` for an EMPTY signature under an EMPTY
    // key, which pinned the always-true mock. Acceptance of valid signatures
    // and the crafted forgeries for all seven verifiers are covered in
    // runar-testing/src/__tests__/f0010-runtime-pq-verifiers.test.ts, where
    // the signers live.
    it('verifyWOTS rejects an empty signature', () => {
      expect(verifyWOTS(toByteString(''), toByteString(''), toByteString(''))).toBe(false);
    });

    it('verifySLHDSA_SHA2_128s rejects an empty signature', () => {
      expect(verifySLHDSA_SHA2_128s(toByteString(''), toByteString(''), toByteString(''))).toBe(false);
    });

    it('verifyRabinSig returns false for invalid signature', () => {
      const n = 1361129467683753853853498429727072846227n * 1361129467683753853853498429727082846007n;
      expect(verifyRabinSig(toByteString('aa'), 0n, toByteString('00'), n)).toBe(false);
    });

    it('verifyRabinSig returns false for zero pubkey', () => {
      expect(verifyRabinSig(toByteString(''), 0n, toByteString(''), 0n)).toBe(false);
    });

    // F-155: verifyRabinSig must enforce the on-chain padding bound
    // 0 <= padding < 65536 (the same bound EmitVerifyRabinSig asserts via
    // OP_WITHIN/OP_VERIFY, and that packages/runar-testing's rabinVerify and
    // Go's rabin.go already enforce). Without it, sig=0 with
    // padding=SHA256(msg) is a universal forgery: for ANY n,
    // (0^2 + SHA256(msg)) mod n == SHA256(msg) mod n trivially.
    describe('verifyRabinSig padding bound (F-155)', () => {
      const n = 1361129467683753853853498429727072846227n * 1361129467683753853853498429727082846007n;

      it('rejects the sig=0 universal-forgery vector regardless of n', () => {
        const msg = toByteString('deadbeef');
        const padding = sha256(msg) as unknown as import('../types.js').ByteString;
        // This proves: the specific GK-GAP-012 forgery (sig=0, padding=SHA256(msg))
        // is rejected. It does not prove the verifier is sound for every
        // sig/padding/n combination outside this bound.
        expect(verifyRabinSig(msg, 0n, padding, n)).toBe(false);
      });

      it('rejects padding at exactly the 65536 boundary even when the equation otherwise holds', () => {
        const msg = toByteString('deadbeef');
        const hashHex = sha256(msg) as unknown as string;
        const hashBN = hexToUnsignedLE(hashHex);
        const padBN = 65536n;
        // Choose a modulus so (0^2 + padBN) % nn === hashBN % nn holds exactly,
        // isolating the boundary check from the forgery arithmetic.
        const nn = hashBN - padBN;
        const paddingHex = leBigIntToHex(padBN);
        expect(verifyRabinSig(msg, 0n, paddingHex as unknown as import('../types.js').ByteString, nn)).toBe(false);
      });

      it('accepts padding just under the boundary (65535) when the equation otherwise holds', () => {
        const msg = toByteString('deadbeef');
        const hashHex = sha256(msg) as unknown as string;
        const hashBN = hexToUnsignedLE(hashHex);
        const padBN = 65535n;
        const nn = hashBN - padBN;
        const paddingHex = leBigIntToHex(padBN);
        expect(verifyRabinSig(msg, 0n, paddingHex as unknown as import('../types.js').ByteString, nn)).toBe(true);
      });

      // N-380 (F-368 follow-up): the script asserts sig < n, so sig + k*n aborts
      // on chain. Proves: with a crafted modulus nn = H - 7, (sig=0, padding=7)
      // is accepted and sig = nn, 2*nn (the same residue, out of range) are
      // rejected. Does not prove the verdict equals Spend's (f368 negatives do).
      it('rejects non-canonical sig >= n that the on-chain gate aborts on (N-380)', () => {
        const msg = toByteString('deadbeef');
        const hashBN = hexToUnsignedLE(sha256(msg) as unknown as string);
        const nn = hashBN - 7n;
        const pad = leBigIntToHex(7n) as unknown as import('../types.js').ByteString;
        expect(verifyRabinSig(msg, 0n, pad, nn)).toBe(true);
        expect(verifyRabinSig(msg, nn, pad, nn)).toBe(false);
        expect(verifyRabinSig(msg, 2n * nn, pad, nn)).toBe(false);
      });

      it('control: an honest signature from the vendored test key still verifies', () => {
        // Vendored from packages/runar-testing/src/crypto/rabin.ts RABIN_TEST_KEY
        // and its rabinSign algorithm, inlined here because runar-lang must not
        // depend on runar-testing (wrong direction of the package graph).
        const p = 1361129467683753853853498429727072846227n;
        const q = 1361129467683753853853498429727082846007n;
        const msg = toByteString('cafebabe');
        const hashHex = sha256(msg) as unknown as string;
        const hashBN = hexToUnsignedLE(hashHex);

        const modPow = (base: bigint, exp: bigint, mod: bigint): bigint => {
          let result = 1n;
          base = ((base % mod) + mod) % mod;
          while (exp > 0n) {
            if (exp & 1n) result = (result * base) % mod;
            exp >>= 1n;
            base = (base * base) % mod;
          }
          return result;
        };
        const isQR = (a: bigint, pp: bigint): boolean =>
          a % pp === 0n || modPow(a, (pp - 1n) / 2n, pp) === 1n;
        const crt = (a1: bigint, m1: bigint, a2: bigint, m2: bigint): bigint => {
          const m = m1 * m2;
          const p1 = modPow(m2, m1 - 2n, m1);
          const p2 = modPow(m1, m2 - 2n, m2);
          return ((a1 * m2 * p1 + a2 * m1 * p2) % m + m) % m;
        };

        let found: { sig: bigint; padding: bigint } | undefined;
        for (let padding = 0n; padding < 1000n && !found; padding++) {
          let target = (hashBN - padding) % n;
          if (target < 0n) target += n;
          if (isQR(target, p) && isQR(target, q)) {
            const sp = modPow(target, (p + 1n) / 4n, p);
            const sq = modPow(target, (q + 1n) / 4n, q);
            const sig = crt(sp, p, sq, q);
            if ((sig * sig + padding) % n === hashBN % n) {
              found = { sig, padding };
            } else {
              const sigAlt = n - sig;
              if ((sigAlt * sigAlt + padding) % n === hashBN % n) {
                found = { sig: sigAlt, padding };
              }
            }
          }
        }
        if (!found) throw new Error('test setup failed: no honest signature found in range');

        const paddingHex = leBigIntToHex(found.padding);
        expect(
          verifyRabinSig(msg, found.sig, paddingHex as unknown as import('../types.js').ByteString, n),
        ).toBe(true);
      });
    });
  });

  // ---- EC operations ----

  describe('EC operations', () => {
    const Gx = BigInt('0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798');
    const Gy = BigInt('0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8');

    it('ecPointX / ecPointY extract coordinates from EC_G', () => {
      expect(ecPointX(EC_G)).toBe(Gx);
      expect(ecPointY(EC_G)).toBe(Gy);
    });

    it('ecMakePoint constructs from coordinates', () => {
      const pt = ecMakePoint(Gx, Gy);
      expect(ecPointX(pt)).toBe(Gx);
      expect(ecPointY(pt)).toBe(Gy);
    });

    it('ecOnCurve validates generator', () => {
      expect(ecOnCurve(EC_G)).toBe(true);
    });

    it('ecOnCurve rejects bad point', () => {
      const bad = ecMakePoint(1n, 1n);
      expect(ecOnCurve(bad)).toBe(false);
    });

    it('ecAdd: G + G = 2G', () => {
      const twoG = ecAdd(EC_G, EC_G);
      const twoGviaM = ecMul(EC_G, 2n);
      expect(ecPointX(twoG)).toBe(ecPointX(twoGviaM));
      expect(ecPointY(twoG)).toBe(ecPointY(twoGviaM));
    });

    it('ecMulGen matches ecMul with G', () => {
      const k = 7n;
      const a = ecMul(EC_G, k);
      const b = ecMulGen(k);
      expect(ecPointX(a)).toBe(ecPointX(b));
      expect(ecPointY(a)).toBe(ecPointY(b));
    });

    it('ecNegate: G + (-G) = identity check', () => {
      const negG = ecNegate(EC_G);
      expect(ecPointY(negG)).toBe(EC_P - Gy);
      expect(ecOnCurve(negG)).toBe(true);
    });

    it('ecModReduce', () => {
      expect(ecModReduce(-3n, EC_N)).toBe(EC_N - 3n);
      expect(ecModReduce(5n, EC_N)).toBe(5n);
    });

    it('ecEncodeCompressed', () => {
      const compressed = ecEncodeCompressed(EC_G);
      // Gy is even, so prefix is 02
      expect(compressed.slice(0, 2)).toBe('02');
      // EC_G uses uppercase hex; ecEncodeCompressed preserves the x-coord from the Point
      expect(compressed.slice(2).toLowerCase()).toBe(EC_G.slice(0, 64).toLowerCase());
      expect(compressed).toHaveLength(66); // 33 bytes
    });
  });

  // ---- Base classes ----

  describe('base classes', () => {
    it('SmartContract.getStateScript returns empty', () => {
      class TestContract extends SmartContract {
        readonly value: bigint;
        constructor(value: bigint) {
          super(value);
          this.value = value;
        }
        public check() {
          return (this as any).getStateScript();
        }
      }
      const c = new TestContract(42n);
      expect(c.check()).toBe('');
    });

    it('SmartContract.buildP2PKH returns P2PKH script', () => {
      class TestContract extends SmartContract {
        constructor() { super(); }
        public getP2PKH(addr: string) {
          return (this as any).buildP2PKH(addr);
        }
      }
      const c = new TestContract();
      const addr = '0000000000000000000000000000000000000000';
      expect(c.getP2PKH(addr)).toBe('76a914' + addr + '88ac');
    });

    it('StatefulSmartContract.addOutput does not throw', () => {
      class TestCounter extends StatefulSmartContract {
        count: bigint;
        constructor(count: bigint) {
          super(count);
          this.count = count;
        }
        public increment() {
          this.count++;
          (this as any).addOutput(10000n, this.count);
        }
      }
      const c = new TestCounter(0n);
      expect(() => c.increment()).not.toThrow();
      expect(c.count).toBe(1n);
    });
  });
});
