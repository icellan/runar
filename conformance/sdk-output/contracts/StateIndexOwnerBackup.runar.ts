import { StatefulSmartContract, assert, checkSig, PubKey, Sig } from 'runar-lang';

/**
 * F-0182: the fund-loss form of the index defect. `owner` (index 1, seeded
 * by constructor argument 0) follows an initialized `tag`. An SDK reading
 * constructorArgs[index] put the BACKUP key in the owner slot, so the backup
 * key could spend and the owner could not. Deployed with (A, B) the state
 * tail must carry A.
 */
export class StateIndexOwnerBackup extends StatefulSmartContract {
  readonly tag: bigint = 7n;
  owner: PubKey;
  readonly backup: PubKey;

  constructor(owner: PubKey, backup: PubKey) {
    super(owner, backup);
    this.owner = owner;
    this.backup = backup;
  }

  public take(sig: Sig) {
    assert(checkSig(sig, this.owner));
  }
}
