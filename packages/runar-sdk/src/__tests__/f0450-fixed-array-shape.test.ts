/**
 * F-0450 (CL-BUG-302): serializeState flattened a grouped FixedArray value
 * without looking at its shape. `[[1,2,3],[4]]` in a 2x2 field has four leaves,
 * so it was written as `[[1,2],[3,4]]`, and extra leaves were dropped.
 *
 * Proves: a value whose length differs from the declared one at any depth is
 * refused, naming the element; the complete set of leaf names still works.
 * Does NOT prove: that a well-shaped state is the one the method expects.
 */
import { describe, it, expect } from 'vitest';
import { serializeState } from '../state.js';

const fields = [{
  name: 'grid', type: 'FixedArray<FixedArray<bigint, 2>, 2>', index: 0,
  fixedArray: {
    elementType: 'FixedArray<bigint, 2>', length: 2,
    syntheticNames: ['grid__0__0', 'grid__0__1', 'grid__1__0', 'grid__1__1'],
  },
}];

describe('F-0450 FixedArray state shape', () => {
  it.each([
    [[[1n, 2n, 3n], [4n, 5n]], "'grid[0]' must have 2 elements, got 3"],
    [[[1n, 2n, 3n], [4n]], "'grid[0]' must have 2 elements, got 3"],
    [[[1n, 2n], [3n]], "'grid[1]' must have 2 elements, got 1"],
    [[[1n, 2n], [3n, 4n], [5n, 6n]], "'grid' must have 2 elements, got 3"],
    [[1n, 2n], "'grid[0]' must be an array of 2 elements, got bigint"],
  ])('refuses %#', (grid, message) => {
    expect(() => serializeState(fields, { grid })).toThrow(message);
  });

  it('accepts the declared shape and the leaf names', () => {
    const want = [1, 2, 3, 4].map((n) => `0${n}00000000000000`).join('');
    expect(serializeState(fields, { grid: [[1n, 2n], [3n, 4n]] })).toBe(want);
    expect(serializeState(fields, { grid__0__0: 1n, grid__0__1: 2n, grid__1__0: 3n, grid__1__1: 4n })).toBe(want);
  });
});
