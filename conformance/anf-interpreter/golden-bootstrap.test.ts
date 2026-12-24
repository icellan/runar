// F-0234 (AG-BUG-060 part 5): the three ANF cross-interpreter suites
// (cross-interpreter, -strict, -real-crypto) used to create a missing golden
// from the TS reference's own output and then assert that output against it.
// In CI a deleted or never-committed golden therefore passed vacuously: the
// reference was graded against itself and the file was written into the
// checkout, unreviewed.
//
// Proves: loadOrPinGolden never writes in CI (any non-false CI, GITHUB_ACTIONS)
// or under RUNAR_ANF_DRIVERS_STRICT=1 and throws naming the golden; reads an
// existing golden unchanged in every mode; still bootstraps locally; and the
// three suites contain no private writeFileSync(expectedPath, ...) any more.
// Does not prove: anything about golden CONTENT (the suites compare that), or
// that CI sets CI. The env is injected; process.env is never mutated and no
// committed golden is touched (scratch directory only).
import { describe, it, expect, afterEach } from 'vitest';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadOrPinGolden } from './golden-bootstrap.js';

const __dirname = dirname(fileURLToPath(import.meta.url));

let scratch: string | undefined;
afterEach(() => {
  if (scratch) rmSync(scratch, { recursive: true, force: true });
  scratch = undefined;
});

function missingGolden(): string {
  scratch = mkdtempSync(join(tmpdir(), 'f0234-'));
  return join(scratch, 'case.json');
}

describe('ANF golden bootstrap (F-0234)', () => {
  for (const env of [
    { CI: 'true' },
    { CI: '1' },
    { GITHUB_ACTIONS: 'true' },
    { RUNAR_ANF_DRIVERS_STRICT: '1' },
  ]) {
    it(`refuses to create a missing golden when ${JSON.stringify(env)}`, () => {
      const path = missingGolden();
      expect(() => loadOrPinGolden(path, { state: { a: 1 } }, env)).toThrow(/case\.json/);
      expect(existsSync(path), 'the golden must not be written').toBe(false);
    });
  }

  it('reads an existing golden unchanged in CI', () => {
    const path = missingGolden();
    writeFileSync(path, JSON.stringify({ state: { a: 2 } }));
    expect(loadOrPinGolden(path, { state: { a: 1 } }, { CI: 'true' })).toEqual({ state: { a: 2 } });
    expect(readFileSync(path, 'utf8')).toBe(JSON.stringify({ state: { a: 2 } }));
  });

  it('still bootstraps a missing golden outside CI', () => {
    const path = missingGolden();
    expect(loadOrPinGolden(path, { state: { a: 1 } }, {})).toEqual({ state: { a: 1 } });
    expect(JSON.parse(readFileSync(path, 'utf8'))).toEqual({ state: { a: 1 } });
  });

  it('the three cross-interpreter suites no longer write goldens themselves', () => {
    for (const f of ['cross-interpreter', 'cross-interpreter-strict', 'cross-interpreter-real-crypto']) {
      const src = readFileSync(join(__dirname, `${f}.test.ts`), 'utf8');
      expect(src, `${f}.test.ts still self-writes a golden`).not.toMatch(/writeFileSync\(expectedPath/);
      expect(src, `${f}.test.ts must use loadOrPinGolden`).toMatch(/loadOrPinGolden[<(]/);
    }
  });
});
