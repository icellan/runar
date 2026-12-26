// Each of these copies is written before the assignment that types its source,
// so typing them takes one pass over the method per link. The passes are capped.
import { SmartContract, assert, checkMultiSig, PubKey, Sig } from 'runar-lang';

export class CopyChain extends SmartContract {
  readonly pk: PubKey;
  constructor(pk: PubKey) { super(pk); this.pk = pk; }
  public go(s1: Sig) {
    let a0 = [];
    let a1 = [];
    let a2 = [];
    let a3 = [];
    let a4 = [];
    let a5 = [];
    let a6 = [];
    let a7 = [];
    let a8 = [];
    let a9 = [];
    let a10 = [];
    let a11 = [];
    let a12 = [];
    let a13 = [];
    let a14 = [];
    let a15 = [];
    a15 = a14;
    a14 = a13;
    a13 = a12;
    a12 = a11;
    a11 = a10;
    a10 = a9;
    a9 = a8;
    a8 = a7;
    a7 = a6;
    a6 = a5;
    a5 = a4;
    a4 = a3;
    a3 = a2;
    a2 = a1;
    a1 = a0;
    a0 = [this.pk];
    assert(checkMultiSig([s1], a0));
  }
}
