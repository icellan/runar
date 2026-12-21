/**
 * F-1439: the specs must not say extractPrevOutputScript checks anything
 * against the transaction, and must document its 3-argument form.
 *
 * Proves: the false sentence is gone, grammar.md gives the 3-arg form and says
 * the tail is free, and the TS compiler accepts that form. Does not prove: the
 * other six tiers (their intent-intrinsic tests do).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { compile } from '../packages/runar-compiler/src/index.js';

const read = (p: string) =>
  readFileSync(resolve(__dirname, '..', p), 'utf8').replace(/\s+/g, ' ');

describe('F-1439: extractPrevOutputScript in the specs', () => {
  it('type-system.md says it reads no input and no preimage', () => {
    const s = read('spec/type-system.md');
    expect(s).not.toContain('checks the script against the implicit `txPreimage` itself');
    expect(s).toContain('reads no input and no preimage');
  });

  it('grammar.md documents the 3-argument form', () => {
    const s = read('spec/grammar.md');
    expect(s).toContain('extractPrevOutputScript(i, prefixHash, prefixLen)');
    expect(s).toContain('bytes after `prefixLen` are not checked');
  });

  it('the documented form compiles', () => {
    const result = compile(`import { StatefulSmartContract, assert, extractPrevOutputScript, len, ByteString } from 'runar-lang';
class Prefix extends StatefulSmartContract {
  readonly h: ByteString;
  constructor(h: ByteString) { super(h); this.h = h; }
  public go() { assert(len(extractPrevOutputScript(0n, this.h, 32n)) > 0n); }
}`, { fileName: 'Prefix.runar.ts' });
    expect(result.success).toBe(true);
  });
});
