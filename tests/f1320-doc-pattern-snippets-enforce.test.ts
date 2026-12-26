/**
 * F-1320: the pattern and format guides must not teach contracts that fail to
 * enforce what the prose promises.
 *
 * Proves: no snippet draws the compiler's dropped-readonly-field or
 * unpaired-locktime warning, the four named patterns compile, and no token
 * snippet ships a merge that trusts a caller-supplied balance.
 * Does not prove: that any snippet is otherwise secure. The compiler has no
 * warning for an unauthenticated argument, so only the known merge shape is
 * checked by name.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { compile } from '../packages/runar-compiler/src/index.js';

const ROOT = resolve(__dirname, '..');
const DOCS = [
  'docs/contract-patterns.md',
  'docs/formats/go.md',
  'docs/formats/move.md',
  'docs/formats/solidity.md',
  'docs/formats/typescript.md',
];
const EXT: Record<string, string> = { typescript: 'ts', ts: 'ts', go: 'go', move: 'move', solidity: 'sol' };
const NAMED = ['CovenantVault', 'Auction', 'FungibleToken', 'SimpleNFT'];

function snippets() {
  return DOCS.flatMap((doc) => {
    const text = readFileSync(resolve(ROOT, doc), 'utf8');
    return [...text.matchAll(/^```(\w+)\n([\s\S]*?)^```/gm)]
      .filter((m) => EXT[m[1]!] && /SmartContract|^module /m.test(m[2]!))
      .map((m) => ({
        doc,
        ext: EXT[m[1]!]!,
        src: m[2]!,
        name: /^\s*(?:export )?(?:class|contract|type|module)\s+(\w+)/m.exec(m[2]!)?.[1] ?? '?',
      }));
  });
}

describe('F-1320: doc pattern snippets enforce what they claim', () => {
  const all = snippets().map((s) => ({
    ...s,
    result: compile(s.src, { fileName: `Snippet.runar.${s.ext}` }),
  }));

  it('finds every named pattern in every guide that teaches it', () => {
    for (const name of NAMED) {
      expect(all.filter((s) => s.name === name).length, name).toBeGreaterThanOrEqual(2);
    }
  });

  it('draws no dropped-field or unpaired-locktime warning', () => {
    const bad = all.flatMap((s) =>
      s.result.diagnostics
        .filter((d) => /eliminated by DCE|does not assert extractSequence/.test(d.message))
        .map((d) => `${s.doc} ${s.name}: ${d.message.slice(0, 90)}`),
    );
    expect(bad).toEqual([]);
  });

  it('compiles the four named patterns', () => {
    const bad = all
      .filter((s) => NAMED.includes(s.name) && !s.result.success)
      .map((s) => `${s.doc} ${s.name}: ${s.result.diagnostics.map((d) => d.message.slice(0, 90)).join('; ')}`);
    expect(bad).toEqual([]);
  });

  it('ships no merge that takes a balance without authenticating the companion parent', () => {
    const bad = all
      .filter((s) => s.name === 'FungibleToken')
      .filter((s) => /\b[Mm]erge\s*\(/.test(s.src) && !/other_?[Pp]arent_?[Tt]x/.test(s.src))
      .map((s) => s.doc);
    expect(bad).toEqual([]);
  });

  it('does not claim the token supply is immutable', () => {
    for (const doc of DOCS) {
      expect(readFileSync(resolve(ROOT, doc), 'utf8'), doc).not.toMatch(/total supply is immutable/i);
    }
  });
});
