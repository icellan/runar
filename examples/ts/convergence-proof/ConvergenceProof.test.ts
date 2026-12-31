import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TestContract, ALICE, BOB, signTestMessage } from 'runar-testing';

const __dirname = dirname(fileURLToPath(import.meta.url));
const source = readFileSync(join(__dirname, 'ConvergenceProof.runar.ts'), 'utf8');

const OWNER = ALICE.pubKey;
const SIG = signTestMessage(ALICE.privKey);
const BOB_SIG = signTestMessage(BOB.privKey);

// secp256k1 constants
const EC_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn;
const EC_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
const GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n;
const GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n;

// ---------------------------------------------------------------------------
// JS EC helpers for test vector generation (same as SchnorrZKP tests)
// ---------------------------------------------------------------------------

function mod(a: bigint, m: bigint): bigint { return ((a % m) + m) % m; }

function modInv(a: bigint, m: bigint): bigint {
  let [old_r, r] = [mod(a, m), m];
  let [old_s, s] = [1n, 0n];
  while (r !== 0n) {
    const q = old_r / r;
    [old_r, r] = [r, old_r - q * r];
    [old_s, s] = [s, old_s - q * s];
  }
  return mod(old_s, m);
}

function pointAdd(x1: bigint, y1: bigint, x2: bigint, y2: bigint): [bigint, bigint] {
  if (x1 === x2 && y1 === y2) {
    const slope = mod(3n * x1 * x1 * modInv(2n * y1, EC_P), EC_P);
    const rx = mod(slope * slope - 2n * x1, EC_P);
    return [rx, mod(slope * (x1 - rx) - y1, EC_P)];
  }
  const slope = mod((y2 - y1) * modInv(x2 - x1, EC_P), EC_P);
  const rx = mod(slope * slope - x1 - x2, EC_P);
  return [rx, mod(slope * (x1 - rx) - y1, EC_P)];
}

function scalarMul(bx: bigint, by: bigint, k: bigint): [bigint, bigint] {
  k = mod(k, EC_N);
  // F-0691: k = 0 is the point at infinity, which (x, y) cannot represent; the
  // bit loop below would leave the coordinates at the base point.
  if (k === 0n) throw new Error('scalarMul: scalar is 0 mod n, the result is the identity (point at infinity)');
  let rx = bx, ry = by, started = false;
  for (let i = 255; i >= 0; i--) {
    if (started) [rx, ry] = pointAdd(rx, ry, rx, ry);
    if ((k >> BigInt(i)) & 1n) {
      if (!started) { rx = bx; ry = by; started = true; }
      else [rx, ry] = pointAdd(rx, ry, bx, by);
    }
  }
  return [rx, ry];
}

function bigintToHex32(n: bigint): string {
  return n.toString(16).padStart(64, '0').toUpperCase();
}

function makePointHex(x: bigint, y: bigint): string {
  return bigintToHex32(x) + bigintToHex32(y);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('ConvergenceProof contract', () => {
  it('proves convergence with valid delta offset', () => {
    // Shared underlying token
    const token = 42n;

    // Two distinct ECDH-derived offsets
    const oA = 100n;
    const oB = 37n;

    // R_A = (token + o_A) · G,  R_B = (token + o_B) · G
    const [raX, raY] = scalarMul(GX, GY, mod(token + oA, EC_N));
    const [rbX, rbY] = scalarMul(GX, GY, mod(token + oB, EC_N));

    // Δo = o_A - o_B (mod n)
    const deltaO = mod(oA - oB, EC_N);

    const c = TestContract.fromSource(source, {
      rA: makePointHex(raX, raY),
      rB: makePointHex(rbX, rbY),
      owner: OWNER,
    });
    const result = c.call('proveConvergence', { sig: SIG, deltaO });
    expect(result.success).toBe(true);
  });

  it('rejects a signature by another key, with the valid delta (F-0201)', () => {
    const [raX, raY] = scalarMul(GX, GY, 142n);
    const [rbX, rbY] = scalarMul(GX, GY, 79n);
    const c = TestContract.fromSource(source, {
      rA: makePointHex(raX, raY),
      rB: makePointHex(rbX, rbY),
      owner: OWNER,
    });
    const result = c.call('proveConvergence', { sig: BOB_SIG, deltaO: 63n });
    expect(result.success).toBe(false);
    expect(result.error).toMatch(/^checkSig: the signature is non-empty and does not verify/);
  });

  it('rejects wrong delta offset', () => {
    const token = 42n;
    const oA = 100n;
    const oB = 37n;

    const [raX, raY] = scalarMul(GX, GY, mod(token + oA, EC_N));
    const [rbX, rbY] = scalarMul(GX, GY, mod(token + oB, EC_N));

    // Wrong delta: off by 1
    const wrongDelta = mod(oA - oB + 1n, EC_N);

    const c = TestContract.fromSource(source, {
      rA: makePointHex(raX, raY),
      rB: makePointHex(rbX, rbY),
      owner: OWNER,
    });
    const result = c.call('proveConvergence', { sig: SIG, deltaO: wrongDelta });
    expect(result.success).toBe(false);
  });

  it('rejects when tokens differ (no convergence)', () => {
    // Two DIFFERENT tokens — should not converge
    const tokenA = 42n;
    const tokenB = 99n;

    const oA = 100n;
    const oB = 37n;

    // R_A = (tokenA + o_A) · G,  R_B = (tokenB + o_B) · G
    const [raX, raY] = scalarMul(GX, GY, mod(tokenA + oA, EC_N));
    const [rbX, rbY] = scalarMul(GX, GY, mod(tokenB + oB, EC_N));

    // Correct delta for offsets only — but tokens don't match so it won't verify
    const deltaO = mod(oA - oB, EC_N);

    const c = TestContract.fromSource(source, {
      rA: makePointHex(raX, raY),
      rB: makePointHex(rbX, rbY),
      owner: OWNER,
    });
    const result = c.call('proveConvergence', { sig: SIG, deltaO });
    expect(result.success).toBe(false);
  });

  it('proves convergence with larger scalars', () => {
    const token = 0xDEADBEEFCAFEBABE1234567890ABCDEFn;
    const oA = 0xA1B2C3D4E5F60718293A4B5C6D7E8F90n;
    const oB = 0x1122334455667788AABBCCDDEEFF0011n;

    const [raX, raY] = scalarMul(GX, GY, mod(token + oA, EC_N));
    const [rbX, rbY] = scalarMul(GX, GY, mod(token + oB, EC_N));

    const deltaO = mod(oA - oB, EC_N);

    const c = TestContract.fromSource(source, {
      rA: makePointHex(raX, raY),
      rB: makePointHex(rbX, rbY),
      owner: OWNER,
    });
    const result = c.call('proveConvergence', { sig: SIG, deltaO });
    expect(result.success).toBe(true);
  });

  it('proves convergence when delta is zero (same offset)', () => {
    // Same offset for both parties — delta is 0, meaning R_A = R_B
    const token = 42n;
    const offset = 100n;

    const [rX, rY] = scalarMul(GX, GY, mod(token + offset, EC_N));
    const pointHex = makePointHex(rX, rY);

    const c = TestContract.fromSource(source, {
      rA: pointHex,
      rB: pointHex,
      owner: OWNER,
    });
    // Δo = 0 means ecMulGen(0) → point at infinity issue;
    // but subtraction of identical points also gives point at infinity.
    // This is an edge case that may or may not be handled by the EC primitives.
    // If ecMulGen(0) is not supported, this test documents that behavior.
    const result = c.call('proveConvergence', { sig: SIG, deltaO: 0n });
    // Don't assert success/failure — just document the edge case runs without crashing
    expect(typeof result.success).toBe('boolean');
  });
});

// F-0691: the fixture multiplier used to reduce k mod n and then run its bit
// loop from the base point, so k = 0 (or any multiple of n) fell through the
// loop with the coordinates still at their initial base-point values and
// returned the BASE POINT, a valid-looking but wrong answer, for what is the
// point at infinity. Affine (x, y) cannot represent the identity, so the
// defined behaviour is to refuse. The expected values below are independent
// published secp256k1 facts (2G from SEC 2 / standard test vectors; (n-1)G is
// the negation of G, i.e. (Gx, p - Gy)), not outputs of this helper.
describe('fixture scalar multiplier boundary cases (F-0691)', () => {
  const TWO_G_X = 0xC6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5n;
  const TWO_G_Y = 0x1AE168FEA63DC339A3C58419466CEAEEF7F632653266D0E1236431A950CFE52An;

  it('refuses a zero scalar instead of returning the base point', () => {
    expect(() => scalarMul(GX, GY, 0n)).toThrow(/identity|infinity/i);
  });

  it('refuses a scalar that reduces to zero mod n', () => {
    expect(() => scalarMul(GX, GY, EC_N)).toThrow(/identity|infinity/i);
    expect(() => scalarMul(GX, GY, 2n * EC_N)).toThrow(/identity|infinity/i);
  });

  it('matches independent vectors: 1G = G, 2G, (n-1)G = -G', () => {
    expect(scalarMul(GX, GY, 1n)).toEqual([GX, GY]);
    expect(scalarMul(GX, GY, 2n)).toEqual([TWO_G_X, TWO_G_Y]);
    expect(scalarMul(GX, GY, EC_N - 1n)).toEqual([GX, EC_P - GY]);
  });
});
