/**
 * F-1339: `@bindingVariant all` fails every time at nVersion 1, not
 * "unpredictably". The behaviour itself is pinned by
 * packages/runar-testing/src/__tests__/binding-variant.test.ts ("'all' is
 * rejected at nVersion = 1 for every sampled spend").
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const doc = readFileSync(resolve(__dirname, '..', 'docs/language-reference.md'), 'utf8').replace(/\s+/g, ' ');

describe('F-1339: @bindingVariant all spend outcome', () => {
  it('says no nVersion 1 spend is accepted, and why', () => {
    expect(doc).not.toContain('fails unpredictably');
    expect(doc).toContain('no spend of an `all` output is accepted at nVersion 1');
    expect(doc).toContain('consensus-invalid');
    expect(doc).toContain('non-standard');
  });
});
