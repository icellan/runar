/**
 * F-1452: the formats README states the one parser exception consistently
 */
import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

describe('F-1452: the formats README states the one parser exception consistently', () => {
  it('does not claim there is no parser exception', () => {
    const doc = read('docs/formats/README.md');
    expect(doc).not.toContain('Frontend parity has no exceptions at the parser level');
    expect(doc).not.toContain('Stack-IR and hex parity are scoped');
  });

  it('names every extension a fixture parserSkips', () => {
    const tests = join(ROOT, 'conformance/tests');
    const skipped = new Set<string>(
      readdirSync(tests)
        .filter((n) => existsSync(join(tests, n, 'source.json')))
        .flatMap((n) => JSON.parse(read(`conformance/tests/${n}/source.json`)).parserSkip ?? []),
    );
    const line = read('docs/formats/README.md').split('\n').find((l) => l.includes('recorded exceptions'))!;
    for (const ext of skipped) expect(line).toContain(`\`${ext}\``);
  });
});
