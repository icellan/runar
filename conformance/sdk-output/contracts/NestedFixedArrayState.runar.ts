import { StatefulSmartContract } from 'runar-lang';
import type { FixedArray } from 'runar-lang';

/**
 * F-0450 fixture: a nested FixedArray state field. Every SDK flattens the
 * grouped value row by row and writes the leaves by position, so each row must
 * have its declared length. The two dimensions differ, so an SDK that swaps
 * them, or misses a row boundary, writes other bytes; `after` shows a shift past
 * the end of the grid.
 */
class NestedFixedArrayState extends StatefulSmartContract {
  grid: FixedArray<FixedArray<bigint, 3>, 2> = [[1n, 2n, 3n], [4n, 5n, 6n]];
  after: bigint = 7n;

  constructor() {
    super();
  }

  public bump() {
    this.grid[1][0] = this.grid[1][0] + 1n;
    this.after = this.after + 1n;
  }
}
