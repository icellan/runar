import { StatefulSmartContract, assert, checkSig } from 'runar-lang';
import type { PubKey, Sig, ByteString } from 'runar-lang';

/** F-0631: zero mutable properties, one output intrinsic, one terminal method. */
class RawPay extends StatefulSmartContract {
  readonly owner: PubKey;

  constructor(owner: PubKey) {
    super(owner);
    this.owner = owner;
  }

  public pay(sig: Sig, dest: ByteString) {
    assert(checkSig(sig, this.owner));
    this.addRawOutput(1000n, dest);
  }

  public claim(sig: Sig) {
    assert(checkSig(sig, this.owner));
  }
}
