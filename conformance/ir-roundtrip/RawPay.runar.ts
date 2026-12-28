import { StatefulSmartContract, assert, checkSig, extractAmount } from 'runar-lang';
import type { PubKey, Sig, ByteString } from 'runar-lang';

/** F-0631: zero mutable properties, one method with output intrinsics, one terminal method. */
class RawPay extends StatefulSmartContract {
  readonly owner: PubKey;

  constructor(owner: PubKey) {
    super(owner);
    this.owner = owner;
  }

  public pay(sig: Sig, dest: ByteString) {
    assert(checkSig(sig, this.owner));
    this.addRawOutput(1000n, dest);
    this.addOutput(extractAmount(this.txPreimage) - 1000n);
  }

  public claim(sig: Sig) {
    assert(checkSig(sig, this.owner));
  }
}
