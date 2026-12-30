/**
 * F-1421: the spec had no rule for the value of `x++` / `++x` used as an
 * expression, or for indexing a ByteString.
 *
 * Proves: the two spec statements exist.
 * Does not prove: the behaviour (f0170-postfix-old-value-parity covers ++/--,
 * f1420-bytestring-index-parity covers ByteString indexing).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const read = (p: string) => readFileSync(resolve(__dirname, '..', p), 'utf8').replace(/\s+/g, ' ');

describe('F-1421: spec rules', () => {
  it('semantics defines postfix and prefix values', () => {
    expect(read('spec/semantics.md')).toContain('Postfix `x++` / `x--` yields the value before the update');
  });

  it('semantics limits the read-before-++/-- refusal to bare locals', () => {
    expect(read('spec/semantics.md')).toContain('an operand that is a bare local (not a parameter)');
  });

  it('grammar defines ByteString indexing', () => {
    expect(read('spec/grammar.md')).toContain('`data[i]` on a `ByteString` is the unsigned value, 0 to 255, of the byte at index `i`');
  });
});
