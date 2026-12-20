import { StatefulSmartContract, verifyWOTS } from 'runar-lang';
import type { ByteString } from 'runar-lang';

/**
 * WotsVerdictProbe -- source for `wots-verdict-probe.anf.json` (F-0712).
 *
 * Every SDK ANF interpreter computes `verifyWOTS` for real: each verdict goes
 * straight into a state field, so a tier that refuses it, answers a constant
 * or null, derives a continuation the covenant refuses.
 *
 * One call writes three verdicts against the committed key `pubKey`:
 * `okValid` for a real signature over `msg` (true), `okFlipped` for the same
 * signature with one bit flipped (false), and `okWrongKey` for the real
 * signature checked against another well-formed 64-byte key (false). Every
 * operand is well formed (a 2144-byte signature, keys of 64 bytes), so the
 * deployed script evaluates false for the last two instead of aborting, and
 * the script oracle can compare all three state fields against a real spend.
 * The abort cases (a truncated signature, a 16-byte key) live in
 * wots-verdict-abort.test.ts.
 */
class WotsVerdictProbe extends StatefulSmartContract {
  readonly pubKey: ByteString;
  okValid: boolean;
  okFlipped: boolean;
  okWrongKey: boolean;

  constructor(pubKey: ByteString, okValid: boolean, okFlipped: boolean, okWrongKey: boolean) {
    super(pubKey, okValid, okFlipped, okWrongKey);
    this.pubKey = pubKey;
    this.okValid = okValid;
    this.okFlipped = okFlipped;
    this.okWrongKey = okWrongKey;
  }

  public probe(msg: ByteString, sig: ByteString, flippedSig: ByteString, wrongKey: ByteString) {
    this.okValid = verifyWOTS(msg, sig, this.pubKey);
    this.okFlipped = verifyWOTS(msg, flippedSig, this.pubKey);
    this.okWrongKey = verifyWOTS(msg, sig, wrongKey);
  }
}
