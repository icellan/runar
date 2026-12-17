import { StatefulSmartContract, assert } from 'runar-lang';

/**
 * F-0473: MUTABLE `boolean` state fields seeded by their INITIALIZERS, not by
 * constructor arguments. `StatefulFlag` (stateful-boolean-true/-false) seeds
 * its flag from a constructor argument; nothing in the corpus pinned the
 * initializer path, and the Zig SDK refused it (its initial-value parser
 * matched only the spelling `bool`, so `flag: boolean = true` was carried as
 * the bytes "true" and the state encoder refused the deploy).
 *
 * Both polarities sit in one contract (`on = true`, `off = false`), so an SDK
 * that writes a constant byte is caught, and the constructor-seeded `count`
 * between and after them pins the flags' offsets and widths (one raw byte,
 * `01` / `00`).
 */
export class StatefulFlagInitializer extends StatefulSmartContract {
  on: boolean = true;
  count: bigint;
  off: boolean = false;

  constructor(count: bigint) {
    super(count);
    this.count = count;
  }

  /** Bumps the counter and swaps the two flags. */
  public toggle() {
    assert(this.count >= 0n);
    this.count++;
    this.on = !this.on;
    this.off = !this.off;
  }
}
