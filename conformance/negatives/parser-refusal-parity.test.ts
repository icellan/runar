import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

/**
 * Shapes a parser must refuse instead of dropping, across the seven compiler
 * binaries. The rows are in parser-refusal-cases.json, which each tier's own
 * parser_refusal unit test reads too.
 *
 * Proves: every tier's CLI refuses each `refuse` row with the shared text and
 * compiles each `accept` row to the recorded hex.
 * Does not prove: anything about shapes that have no row.
 */
interface Row { item: string; name: string; file: string; src: string; want?: string | null; hex?: string }
const corpus = JSON.parse(readFileSync(resolve(__dirname, 'parser-refusal-cases.json'), 'utf8')) as {
  refuse: Row[]; accept: Row[];
};
const TIERS = buildSourceTiers();

let dir = '';
beforeAll(() => { dir = mkdtempSync(join(tmpdir(), 'parser-refusal-')); });
afterAll(() => { if (dir) rmSync(dir, { recursive: true, force: true }); });
function write(row: Row): string {
  const path = join(mkdtempSync(join(dir, 'c-')), row.file);
  writeFileSync(path, row.src);
  return path;
}
const each = (f: (t: Tier) => string): Record<string, string> => Object.fromEntries(TIERS.map((t) => [t.id, f(t)]));

describe('parser refusals agree in all seven tiers', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const row of corpus.refuse) {
    it(`${row.item} refuses: ${row.name}`, () => {
      const path = write(row);
      const got = each((t) => {
        const j = judge(t, path);
        if (j.verdict !== 'rejected') return `ACCEPTED: ${compileHex(t, path)}`;
        // F-0944: no token-kind number and no exception text of the host language.
        if (/token kind \d|invalid literal for int|For input string/.test(j.diag)) return `internal text: ${j.diag.slice(0, 400)}`;
        return j.diag.includes(row.want ?? '') ? 'refused' : `wrong diagnostic: ${j.diag.slice(0, 400)}`;
      });
      expect(got).toEqual(each(() => 'refused'));
    }, 900_000);
  }

  for (const row of corpus.accept) {
    it(`${row.item} accepts: ${row.name}`, () => {
      const path = write(row);
      const got = each((t) => {
        const j = judge(t, path);
        return j.verdict === 'accepted' ? compileHex(t, path) : `REFUSED: ${j.diag.slice(-300)}`;
      });
      expect(got).toEqual(each(() => row.hex!));
    }, 900_000);
  }
});
