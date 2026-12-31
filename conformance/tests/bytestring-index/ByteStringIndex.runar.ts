import { StatefulSmartContract, assert, ByteString } from 'runar-lang';

/**
 // @ts-expect-error bigint index
 * ByteStringIndex -- `data[i]` on a ByteString (F-1420).
 *
 * The read is the unsigned value, 0 to 255, of the byte at index `i`, typed
 * bigint. The script fails when there is no such byte.
 *
 *   store    -- the byte becomes state, so the spender's next state and the
 *               script have to agree on it.
 *   check    -- a constant index, and a run-time index in a private helper.
 *               Nothing but the index itself guards against a missing byte.
 *   sumFirst -- the index is a loop variable.
 */
class ByteStringIndex extends StatefulSmartContract {
  last: bigint;

  constructor(last: bigint) {
    super(last);
    this.last = last;
  }

  private byteAt(data: ByteString, i: bigint): bigint {
    // @ts-expect-error bigint index
    return data[i];
  }

  public store(data: ByteString, i: bigint) {
    // @ts-expect-error bigint index
    this.last = data[i];
  }

  public check(data: ByteString, i: bigint, first: bigint, value: bigint) {
    // @ts-expect-error bigint index
    assert(data[0n] === first);
    assert(this.byteAt(data, i) === value);
  }

  public sumFirst(data: ByteString, total: bigint) {
    let sum: bigint = 0n;
    for (let i: bigint = 0n; i < 3n; i++) {
      // @ts-expect-error bigint index
      sum = sum + data[i];
    }
    assert(sum === total);
  }
}
