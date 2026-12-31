/**
 * F-0222 (CX-BUG-125): when a settlement broadcast fails, the blackjack webapp
 * still moves to the `settlement` phase and offers no retry. The README did not
 * say so.
 *
 * Proves: the README states the limitation. The behaviour was reproduced by hand
 * against a fake node; this test does not run the server.
 * Does not fix it: a retry flow is a redesign of the demo.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const doc = readFileSync(resolve(__dirname, '..', 'examples/end2end-example/webapp-blackjack/README.md'), 'utf8');

describe('F-0222: a failed settlement cannot be retried, and the README says so', () => {
  it('names the terminal phase and the missing retry', () => {
    expect(doc).toMatch(/A failed settlement cannot be retried/);
    expect(doc).toMatch(/the round still moves to `settlement`/);
  });

  it('says New Game is refused too', () => {
    expect(readFileSync(resolve(__dirname, '..', 'examples/end2end-example/webapp-blackjack/README.md'), 'utf8')).toContain('New Round and New Game are refused while a contract is unsettled');
  });
});
