/**
 * F-0221 (CX-BUG-124): when a later seat fails to deploy, the blackjack webapp
 * keeps the earlier contracts and refuses every further step, with no way to
 * settle or refund them. The README did not say so.
 *
 * Proves: the README states the limitation. The behaviour was reproduced by hand
 * against a fake node; this test does not run the server.
 * Does not fix it: a recovery path is a redesign of the demo.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const doc = readFileSync(resolve(__dirname, '..', 'examples/end2end-example/webapp-blackjack/README.md'), 'utf8');

describe('F-0221: partial deployment has no recovery, and the README says so', () => {
  it('names the stuck state and the stranded contracts', () => {
    expect(doc).toMatch(/A deal that fails partway has no recovery/);
    expect(doc).toMatch(/cannot settle or refund them/);
  });

  it('names the failed-mine case', () => {
    expect(readFileSync(resolve(__dirname, '..', 'examples/end2end-example/webapp-blackjack/README.md'), 'utf8')).toContain('the block the app mines afterwards fails');
  });
});
