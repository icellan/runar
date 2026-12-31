// F-0063 — bn254G1ScalarMul must refuse a base point that is not on the curve.
// The ladder computes ((k mod r) + 3r)*P, which is k*P only on the curve; for
// P = (x, 0) every tier used to answer the all-zero O whatever k was. The
// parity leg pins the bytes to Go; the execution leg in go-only-parity.test.ts
// runs each tier's script on @bsv/sdk's Spend.
import { SmartContract, assert, bn254G1ScalarMul } from 'runar-lang';
import type { ByteString, Point } from 'runar-lang';

export class GoOnlyBn254G1ScalarMul extends SmartContract {
  constructor() { super(); }
  public verify(p: Point, k: bigint, expected: ByteString) {
    assert(bn254G1ScalarMul(p, k) === expected);
  }
}
