/**
 * F-1416 (CL-DOC-024): CHANGELOG [Unreleased] had no entry for several
 * fund-safety and byte-breaking compiler changes made after 1.0.0-rc.1.
 *
 * Proves: the [Unreleased] section names BUG-100, BUG-101, the preimage binding
 * sizes and @bindingVariant, D25, D26, D27
 * and the verifySP1FRI refusal.
 * Does not prove: that the section is complete.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const log = readFileSync(resolve(__dirname, '..', 'CHANGELOG.md'), 'utf8');
const unreleased = log.slice(log.indexOf('## [Unreleased]'), log.indexOf('## [1.0.0-rc.1]'));

describe('F-1416: [Unreleased] records the changes since 1.0.0-rc.1', () => {
  it.each(['BUG-100', 'BUG-101', '422 bytes', '@bindingVariant', '(D25)', '(D26)', '(D27)', 'verifySP1FRI'])('names %s', (term) => {
    expect(unreleased).toContain(term);
  });

  const flat = unreleased.replace(/\s+/g, ' ');
  it.each([
    'This list is not complete',
    '`blake3Compress` still uses `block_len` 64',
    'ecAdd(P, P)',
    'SLH-DSA',
    'cannot be spent through them',
    'timestamp literal',
  ])('says %s', (text) => {
    expect(flat).toContain(text);
  });
});
