import { describe, it, expect } from 'vitest';
import { childFailureCause } from './support/child-failure.js';

// F-1319 (LC-DOC-010) — on a fresh worktree the loop-bound tests blamed the
// heap for a missing runar-ir-schema build. The first two inputs are what Node
// prints in the two cases.
describe('F-1319: the reported cause of a failed child compile', () => {
  it('names the missing module and the build command', () => {
    const cause = childFailureCause(
      "node:internal/modules/run_main:107\n    triggerUncaughtException(\n\nError [ERR_MODULE_NOT_FOUND]: Cannot find module " +
        "'/repo/packages/runar-ir-schema/dist/index.js' imported from /repo/packages/runar-compiler/src/index.ts",
    );
    expect(cause).toContain('runar-ir-schema/dist/index.js');
    expect(cause).toContain('pnpm run build');
    expect(cause).not.toMatch(/heap/);
  });

  it('names the heap only when Node does', () => {
    expect(childFailureCause('FATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory')).toMatch(/heap/);
    expect(childFailureCause('TypeError: x is not a function')).toBe('unknown cause');
  });
});
