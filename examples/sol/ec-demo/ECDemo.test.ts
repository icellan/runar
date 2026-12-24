import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TestContract } from 'runar-testing';

const __dirname = dirname(fileURLToPath(import.meta.url));
const source = readFileSync(join(__dirname, 'ECDemo.runar.sol'), 'utf8');
const FILE_NAME = 'ECDemo.runar.sol';

/**
 * ECDemo (Solidity) tests — uses real secp256k1 points.
 * See examples/ts/ec-demo/ECDemo.test.ts for detailed explanations.
 */
describe('ECDemo (Solidity)', () => {
  const Gx = '79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798';
  const Gy = '483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8';
  const mockPt = Gx + Gy;

  const GxN = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n;
  const GyN = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n;
  const EC_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn;

  const G2x = 'C6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5';
  const G2y = '1AE168FEA63DC339A3C58419466CEAEEF7F632653266D0E1236431A950CFE52A';
  const otherPt = G2x + G2y;
  const G2xN = 0xC6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5n;
  const G2yN = 0x1AE168FEA63DC339A3C58419466CEAEEF7F632653266D0E1236431A950CFE52An;
  const G3xN = 0xF9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9n;
  const G3yN = 0x388F7B0F632DE8140FE337E62A37F3566500A99934C2231B6CB9FD7584B8E672n;

  it('checkX extracts x-coordinate', () => {
    const c = TestContract.fromSource(source, { pt: mockPt }, FILE_NAME);
    expect(c.call('checkX', { expectedX: GxN }).success).toBe(true);
  });

  it('checkX rejects wrong value', () => {
    const c = TestContract.fromSource(source, { pt: mockPt }, FILE_NAME);
    const r = c.call('checkX', { expectedX: 999n });
    // F-1253: `success === false` alone also accepts any setup or interpreter
    // failure. 999n is not G's X, so the coordinate assertion is what fires, and the
    // interpreter reports a failed assertion as exactly 'assert failed'.
    expect(GxN).not.toBe(999n);
    expect(r.success).toBe(false);
    expect(r.error).toBe('assert failed');
  });

  it('checkY extracts y-coordinate', () => {
    const c = TestContract.fromSource(source, { pt: mockPt }, FILE_NAME);
    expect(c.call('checkY', { expectedY: GyN }).success).toBe(true);
  });

  it('checkMakePoint constructs point', () => {
    const c = TestContract.fromSource(source, { pt: mockPt }, FILE_NAME);
    expect(c.call('checkMakePoint', { x: GxN, y: GyN, expectedX: GxN, expectedY: GyN }).success).toBe(true);
  });

  it('checkOnCurve validates G', () => {
    const c = TestContract.fromSource(source, { pt: mockPt }, FILE_NAME);
    expect(c.call('checkOnCurve').success).toBe(true);
  });

  it('checkAdd: G + 2G = 3G', () => {
    const c = TestContract.fromSource(source, { pt: mockPt }, FILE_NAME);
    expect(c.call('checkAdd', { other: otherPt, expectedX: G3xN, expectedY: G3yN }).success).toBe(true);
  });

  it('checkMul: G * 2 = 2G', () => {
    const c = TestContract.fromSource(source, { pt: mockPt }, FILE_NAME);
    expect(c.call('checkMul', { scalar: 2n, expectedX: G2xN, expectedY: G2yN }).success).toBe(true);
  });

  it('checkMulGen: ecMulGen(2) = 2G', () => {
    const c = TestContract.fromSource(source, { pt: mockPt }, FILE_NAME);
    expect(c.call('checkMulGen', { scalar: 2n, expectedX: G2xN, expectedY: G2yN }).success).toBe(true);
  });

  it('checkNegate: y becomes P - Gy', () => {
    const c = TestContract.fromSource(source, { pt: mockPt }, FILE_NAME);
    expect(c.call('checkNegate', { expectedNegY: EC_P - GyN }).success).toBe(true);
  });

  it('checkNegateRoundtrip', () => {
    const c = TestContract.fromSource(source, { pt: mockPt }, FILE_NAME);
    expect(c.call('checkNegateRoundtrip').success).toBe(true);
  });

  it('checkModReduce positive', () => {
    const c = TestContract.fromSource(source, { pt: mockPt }, FILE_NAME);
    expect(c.call('checkModReduce', { value: 17n, modulus: 5n, expected: 2n }).success).toBe(true);
  });

  it('checkModReduce negative', () => {
    const c = TestContract.fromSource(source, { pt: mockPt }, FILE_NAME);
    expect(c.call('checkModReduce', { value: -3n, modulus: 5n, expected: 2n }).success).toBe(true);
  });

  it('checkEncodeCompressed', () => {
    const c = TestContract.fromSource(source, { pt: mockPt }, FILE_NAME);
    expect(c.call('checkEncodeCompressed', { expected: '02' + Gx }).success).toBe(true);
  });

  it('checkMulIdentity: 1 * G = G', () => {
    const c = TestContract.fromSource(source, { pt: mockPt }, FILE_NAME);
    expect(c.call('checkMulIdentity').success).toBe(true);
  });

  it('checkAddOnCurve: G + 2G on curve', () => {
    const c = TestContract.fromSource(source, { pt: mockPt }, FILE_NAME);
    expect(c.call('checkAddOnCurve', { other: otherPt }).success).toBe(true);
  });

  it('checkMulGenOnCurve: 42*G on curve', () => {
    const c = TestContract.fromSource(source, { pt: mockPt }, FILE_NAME);
    expect(c.call('checkMulGenOnCurve', { scalar: 42n }).success).toBe(true);
  });
});
