import { StatefulSmartContract, assert } from 'runar-lang';
import type { ByteString } from 'runar-lang';

/**
 * ByteStringEqCase -- source for `bytestring-eq-case.anf.json`.
 *
 * F-0626: OP_EQUAL compares bytes, but every SDK interpreter compared the hex
 * TEXT of two ByteStrings, so a caller argument written in upper-case hex was
 * "different" from the same bytes in lower case. Called with same = "ABCD" and
 * other = "ABCE" against want = "abcd", the script counts one hit and one miss
 * and passes the assert.
 */
class ByteStringEqCase extends StatefulSmartContract {
  readonly want: ByteString;
  hits: bigint;
  misses: bigint;

  constructor(want: ByteString, hits: bigint, misses: bigint) {
    super(want, hits, misses);
    this.want = want;
    this.hits = hits;
    this.misses = misses;
  }

  public probe(same: ByteString, other: ByteString) {
    if (same === this.want) {
      this.hits = this.hits + 1n;
    }
    if (same !== this.want) {
      this.misses = this.misses + 10n;
    }
    if (other !== this.want) {
      this.misses = this.misses + 1n;
    }
    assert(same === this.want);
  }
}
