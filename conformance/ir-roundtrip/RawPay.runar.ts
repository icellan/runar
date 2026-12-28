import { StatefulSmartContract, assert, checkSig, extractAmount } from 'runar-lang';
import type { PubKey, Sig, ByteString } from 'runar-lang';

/** F-0631: zero mutable properties, one output intrinsic, one terminal method. */
class RawPay extends StatefulSmartContract {
  readonly owner: PubKey;

  constructor(owner: PubKey) {
    super(owner);
    this.owner = owner;
  }

  /** @sighash SINGLE|FORKID */
  public pay(sig: Sig, dest: ByteString) {
    assert(checkSig(sig, this.owner));
    this.addRawOutput(extractAmount(this.txPreimage), dest);
  }

  public claim(sig: Sig) {
    assert(checkSig(sig, this.owner));
  }
}
