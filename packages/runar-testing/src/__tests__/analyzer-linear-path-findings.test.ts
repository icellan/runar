/**
 * A finding on the only path of a branchless script carried no `path`, though
 * spec/script-analyzer-format.md §8.2 asks for one, scripts with branches have
 * it, and the six other tiers write it.
 *
 * Proves: the stack finding of a linear script names the linear path.
 */
import { expect, it } from 'vitest';
import { analyzeScript } from '../analyzer/index.js';

it('a stack finding on a linear script names its path', () => {
  const finding = analyzeScript('6a51').findings.find((f) => f.code === 'UNREACHABLE_AFTER_RETURN');
  expect(finding?.path).toBe('linear (no branches)');
});
