/**
 * F-1434: byte identity is a tested property of the corpus, not of every source
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

describe('F-1434: byte identity is a tested property of the corpus, not of every source', () => {
  it('each identity sentence names the conformance corpus', () => {
    for (const [file, marker] of [
      ['README.md', 'All nine surface formats parse into the same AST'],
      ['docs/formats/README.md', 'Every input format goes through the same pipeline'],
      ['docs/testing-guide.md', '**Cross-tier `runar debug`**'],
    ] as const) {
      const line = read(file).split('\n').find((l) => l.includes(marker))!;
      expect(line, file).toContain('conformance corpus');
      expect(line, file).not.toContain('every contract that is not');
      expect(line, file).not.toContain('fully stable');
    }
  });
});
