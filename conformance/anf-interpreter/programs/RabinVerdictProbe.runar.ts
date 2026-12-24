import { StatefulSmartContract, verifyRabinSig } from 'runar-lang';
import type { ByteString, RabinSig, RabinPubKey } from 'runar-lang';

/**
 * RabinVerdictProbe -- source for `rabin-verdict-probe.anf.json` (X-0044).
 *
 * Every SDK ANF interpreter computes `verifyRabinSig` for real: the verdict
 * goes straight into a state field, so a tier that refuses it, answers a
 * constant, or reads an operand by its signed value instead of its stack bytes
 * (F-144) derives a continuation the covenant refuses.
 *
 * One call writes two verdicts with the SAME signature: `okValid` over the
 * message it signs (true) and `okInvalid` over another message (false). Both
 * operands stay in range (padding < 65536, sig < n), so the deployed script
 * evaluates false for the second verdict instead of aborting, and the script
 * oracle can compare both state fields against a real spend.
 */
class RabinVerdictProbe extends StatefulSmartContract {
  readonly pubKey: RabinPubKey;
  okValid: boolean;
  okInvalid: boolean;

  constructor(pubKey: RabinPubKey, okValid: boolean, okInvalid: boolean) {
    super(pubKey, okValid, okInvalid);
    this.pubKey = pubKey;
    this.okValid = okValid;
    this.okInvalid = okInvalid;
  }

  public probe(msg: ByteString, sig: RabinSig, padding: ByteString, otherMsg: ByteString) {
    this.okValid = verifyRabinSig(msg, sig, padding, this.pubKey);
    this.okInvalid = verifyRabinSig(otherMsg, sig, padding, this.pubKey);
  }
}
