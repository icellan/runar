import { SmartContract, assert } from 'runar-lang';

/**
 * HelperLoopIterShadow -- a private helper whose `for` loop iterator has the
 * same name (`i`) as a local of the public method that calls it (F-0165).
 *
 * The helper is inlined into the caller's stack, so the two `i` slots share
 * one stack map. Two name-based lookups in stack lowering used to confuse them,
 * in all seven compilers:
 *
 *   liveLocal -- the caller's `i` is live after the call. The per-lap loop
 *                cleanup removed "the slot named i" once the helper's body had
 *                consumed its own iterator, which was the CALLER's `i`; a dead
 *                residue then answered `i === ex`. The pre-fix script accepted
 *                (a=1, b=0, ex=1), which the source rejects.
 *   deadLocal -- the caller's `i` is dead before the call. helperOuterReads
 *                counted the helper loop's read of its own iterator as a read
 *                of the caller's `i`, so the caller kept its `i` alive across
 *                the call. The script was correct but carried extra stack
 *                shuffling; the fix makes it the same bytes as the renamed form.
 *
 * The goldens are the post-fix bytes, which equal those of the same contract
 * with the helper's iterator renamed.
 */
class HelperLoopIterShadow extends SmartContract {
  constructor() {
    super();
  }

  private sumIs(n: bigint): boolean {
    let s: bigint = 0n;
    for (let i: bigint = 0n; i < 1n; i++) {
      s = s + i;
    }
    return s === n;
  }

  public liveLocal(a: bigint, b: bigint, ex: bigint) {
    let i: bigint = a;
    i = i + 1n;
    assert(this.sumIs(b));
    assert(i === ex);
  }

  public deadLocal(a: bigint, b: bigint, ex: bigint) {
    let i: bigint = a;
    assert(i === ex);
    assert(this.sumIs(b));
  }
}
