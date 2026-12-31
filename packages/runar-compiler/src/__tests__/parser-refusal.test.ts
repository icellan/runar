import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { parse } from '../passes/01-parse.js';

/**
 * Shapes a parser must refuse instead of dropping, TypeScript tier. The rows
 * are the cross-tier ones in conformance/negatives/parser-refusal-cases.json;
 * each other tier has the same test over the same file.
 *
 * Proves: this tier's parser refuses every `refuse` row with the shared text
 * and parses every `accept` row without an error.
 * Does not prove: the other tiers, or the emitted bytes
 * (conformance/negatives/parser-refusal-parity.test.ts).
 */
interface Row { item: string; name: string; file: string; src: string; want?: string | null }
const corpus = JSON.parse(
  readFileSync(resolve(__dirname, '../../../../conformance/negatives/parser-refusal-cases.json'), 'utf8'),
) as { refuse: Row[]; accept: Row[] };

const errors = (row: Row) =>
  parse(row.src, row.file).errors.filter((d) => d.severity === 'error').map((d) => d.message);

describe('parser refusals', () => {
  it('has rows', () => {
    expect(corpus.refuse.length).toBeGreaterThan(0);
    expect(corpus.accept.length).toBeGreaterThan(0);
  });
  for (const row of corpus.refuse) {
    it(`${row.item} refuses: ${row.name}`, () => {
      expect(errors(row).join('\n')).not.toBe('');
      expect(errors(row).join('\n')).toContain(row.want ?? '');
    });
  }
  for (const row of corpus.accept) {
    it(`${row.item} accepts: ${row.name}`, () => {
      expect(errors(row)).toEqual([]);
      expect(parse(row.src, row.file).contract).not.toBeNull();
    });
  }
});
