/**
 * F-1346: the SP1 FRI vector READMEs must not say the compiled covenant accepts
 * anything. v1 refuses verifySP1FRI and the emitted body is fail-closed.
 *
 * Proves: the stale acceptance sentences are gone, each affected README names
 * the fail-closed state, and gen.go carries the same bad_vk text it wrote.
 * Does not prove: the on-chain behaviour (the Go sp1_fri tests do).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const read = (p: string) =>
  readFileSync(resolve(__dirname, 'vectors/sp1/fri', p), 'utf8');
const docs = ['README.md', 'corruptions/README.md', 'corruptions/bad_vk/README.md', 'evm-guest/README.md'];

describe('F-1346: SP1 FRI vector READMEs', () => {
  it.each(docs)('%s states fail-closed and claims no acceptance', (doc) => {
    const text = read(doc).replace(/\s+/g, ' ');
    expect(text).toMatch(/fail-closed/);
    for (const stale of [
      'covenant will accept',
      'covenant accepts',
      'locking script accepts',
      '**ACCEPTS**',
      '| canonical fixture | accepts | accepts |',
      'is accepted by the go-sdk',
      'by the compiled PoC covenant',
      'accepted under one verifying key',
    ]) {
      expect(text, stale).not.toContain(stale);
    }
  });

  it('lists all four checks that are not emitted', () => {
    const text = read('corruptions/README.md').replace(/\s+/g, ' ');
    expect(text).toContain('out-of-domain constraint check');
    expect(text).toContain('All four must land before the abort can be removed');
  });

  it('gen.go reproduces the committed bad_vk README', () => {
    const gen = read('corruptions/gen.go');
    const literal = /const badVkReadme = `([\s\S]*?)`\n\n/.exec(gen)![1]!;
    expect(literal.replaceAll('` + "`', '`').replaceAll('` + "', '').replaceAll('" + `', ''))
      .toBe(read('corruptions/bad_vk/README.md'));
  });
});
