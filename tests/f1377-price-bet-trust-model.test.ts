/**
 * F-1377: the PriceBet walkthrough must not claim there is no trusted party.
 * The attested price decides which participant can settle.
 *
 * Proves: the printed string states the trust placed in the oracle. Does not
 * prove: anything about the contract (its own tests do).
 */
import { it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

it('F-1377: dump-compiled.ts states the oracle is trusted for price accuracy', () => {
  const text = readFileSync(
    resolve(__dirname, '../examples/end2end-example/ts/dump-compiled.ts'), 'utf8',
  ).replace(/\s+/g, ' ');
  expect(text).not.toContain('NO TRUSTED THIRD PARTY');
  expect(text).not.toContain('cannot steal funds or choose a winner');
  expect(text).toContain('trusted for price accuracy');
  expect(text).toContain('decides which participant can authorize settlement');
});
