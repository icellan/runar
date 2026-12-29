/**
 * F-0211 (CL-BUG-425): every blackjack settle and cancel spend is rejected by
 * the compiled script, while the README said the contracts are settled on-chain.
 *
 * Proves: the README warns that settlement does not currently work.
 * Does not fix it: patching the spend builder or rebuilding it on the SDK is an
 * open decision. Delete this test with the warning once the spends verify.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const doc = readFileSync(resolve(__dirname, '..', 'examples/end2end-example/webapp-blackjack/README.md'), 'utf8');

describe('F-0211: the README does not claim a working settlement', () => {
  it('warns that the settle and cancel spends are rejected', () => {
    expect(doc).toMatch(/Settlement does not currently work/);
    expect(doc).toMatch(/OP_CHECKSIGVERIFY/);
  });
});
