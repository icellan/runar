import { StatefulSmartContract, assert, checkSig, len } from 'runar-lang';
import type { ByteString, PubKey, Sig } from 'runar-lang';

// F-1345 cross-SDK vector source. `burn` writes no state and adds no output, so
// it is a terminal method: a call to it must not re-create this contract.
class TerminalVault extends StatefulSmartContract {
  data: ByteString;
  readonly owner: PubKey;

  constructor(data: ByteString, owner: PubKey) {
    super(data, owner);
    this.data = data;
    this.owner = owner;
  }

  public post(d: ByteString, sig: Sig) {
    assert(checkSig(sig, this.owner));
    this.data = d;
  }

  public burn(sig: Sig) {
    assert(len(this.data) == 3n);
    assert(checkSig(sig, this.owner));
  }
}
