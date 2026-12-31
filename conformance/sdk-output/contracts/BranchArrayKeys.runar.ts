import { StatefulSmartContract, assert, checkMultiSig } from 'runar-lang';
import type { PubKey, Sig } from 'runar-lang';

/**
 * The keys that must sign depend on a branch: p3 and p4 for x > 5, else p1 and
 * p2. All seven compilers used to check p1 and p2 in both cases.
 */
export class BranchArrayKeys extends StatefulSmartContract {
  c: bigint = 0n;
  readonly p1: PubKey;
  readonly p2: PubKey;
  readonly p3: PubKey;
  readonly p4: PubKey;

  constructor(p1: PubKey, p2: PubKey, p3: PubKey, p4: PubKey) {
    super(p1, p2, p3, p4);
    this.p1 = p1;
    this.p2 = p2;
    this.p3 = p3;
    this.p4 = p4;
  }

  public m(s1: Sig, s2: Sig, x: bigint) {
    let k = [this.p1, this.p2];
    if (x > 5n) { k = [this.p3, this.p4]; }
    this.c = x;
    assert(checkMultiSig([s1, s2], k));
  }
}
