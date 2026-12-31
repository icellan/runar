import { StatefulSmartContract, assert, checkSig, extractAmount } from 'runar-lang';
import type { PubKey, Sig } from 'runar-lang';

/**
 * Fixture of the F-0463 cross-SDK call vector (`merge-null-args.json`): a merge
 * method with TWO PubKey params. The caller names `referee`; `owner` is left
 * null, so the SDK must take it from the signer, for every contract input. An
 * SDK that fills it from the first PubKey param pushes the referee's key.
 *
 * The continuation is an explicit `addOutput`, which is what allows several
 * inputs to share it (D25).
 */
class TwoKeyMerge extends StatefulSmartContract {
  count: bigint;
  readonly refereeKey: PubKey;
  readonly ownerKey: PubKey;

  constructor(count: bigint, refereeKey: PubKey, ownerKey: PubKey) {
    super(count, refereeKey, ownerKey);
    this.count = count;
    this.refereeKey = refereeKey;
    this.ownerKey = ownerKey;
  }

  public merge(referee: PubKey, sig: Sig, owner: PubKey) {
    assert(referee === this.refereeKey);
    assert(owner === this.ownerKey);
    assert(checkSig(sig, owner));
    this.addOutput(extractAmount(this.txPreimage), this.count + 1n);
  }
}
