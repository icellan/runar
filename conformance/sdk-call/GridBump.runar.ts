import { StatefulSmartContract } from 'runar-lang';
import type { FixedArray } from 'runar-lang';

/**
 * Fixture of the F-0448 cross-SDK call vector for array state
 * (`array-outputs-then-call.json`). The compiler splits `grid` into the scalars
 * `grid__0` and `grid__1`. An SDK that keeps both forms after a call must not
 * let the old scalars win over a grouped value the caller passes later.
 */
class GridBump extends StatefulSmartContract {
  grid: FixedArray<bigint, 2> = [1n, 2n];

  constructor() {
    super();
  }

  public bump() {
    this.grid[0] = this.grid[0] + 1n;
  }
}
