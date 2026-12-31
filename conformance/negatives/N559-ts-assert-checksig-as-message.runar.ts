import { SmartContract, assert, checkSig, Sig, PubKey } from 'runar-lang';

// F-0484: the second argument of assert is a message that is not compiled, so
// the signature check below would not be in the script.
class AssertCheckSigAsMessage extends SmartContract {
  readonly y: bigint;

  constructor(y: bigint) {
    super(y);
    this.y = y;
  }

  public unlock(x: bigint, sig: Sig, pubKey: PubKey) {
    assert(x === this.y, checkSig(sig, pubKey));
  }
}
