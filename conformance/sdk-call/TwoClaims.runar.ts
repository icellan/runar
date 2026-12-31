import { StatefulSmartContract, assert, checkSig } from 'runar-lang';
import type { PubKey, Sig } from 'runar-lang';

/**
 * Fixture of the F-0262 cross-SDK call vector (`preimage-param-call.json`): a
 * StatefulSmartContract without mutable state. The compiler still checks a
 * preimage at every method entry, so the SDK must fill the `txPreimage` param
 * and push the selector after it. In `claimWith` a caller argument sits between
 * the signature and the preimage.
 */
class TwoClaims extends StatefulSmartContract {
  readonly pubKey: PubKey;

  constructor(pubKey: PubKey) {
    super(pubKey);
    this.pubKey = pubKey;
  }

  public claim(sig: Sig) {
    assert(checkSig(sig, this.pubKey));
  }

  public claimWith(sig: Sig, code: bigint) {
    assert(code === 7n);
    assert(checkSig(sig, this.pubKey));
  }
}
