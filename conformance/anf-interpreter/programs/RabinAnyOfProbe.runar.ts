import { StatefulSmartContract, verifyRabinSig } from 'runar-lang';
import type { ByteString, RabinSig, RabinPubKey } from 'runar-lang';

/**
 * RabinAnyOfProbe -- source for `rabin-any-of-probe.anf.json` (X-0044 round 2).
 *
 * The any-of-N pattern `rabin-codegen.ts` documents: one shared signature
 * checked against two moduli. When sig >= k1 the compiled script ABORTS at the
 * k1 check (the F-368 sig < n gate) instead of evaluating that arm false, so
 * the spend fails even though the k2 arm would verify. An interpreter that
 * answers false there reports `ok = true` for a spend the chain rejects.
 */
class RabinAnyOfProbe extends StatefulSmartContract {
  readonly k1: RabinPubKey;
  readonly k2: RabinPubKey;
  ok: boolean;

  constructor(k1: RabinPubKey, k2: RabinPubKey, ok: boolean) {
    super(k1, k2, ok);
    this.k1 = k1;
    this.k2 = k2;
    this.ok = ok;
  }

  public probe(msg: ByteString, sig: RabinSig, padding: ByteString) {
    this.ok = verifyRabinSig(msg, sig, padding, this.k1) || verifyRabinSig(msg, sig, padding, this.k2);
  }
}
