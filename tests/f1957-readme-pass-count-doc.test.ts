/**
 * F-1957: the README pass list includes fixed-array expansion
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

describe('F-1957: the README pass list includes fixed-array expansion', () => {
  it('names pass 3b and drops the bare six-pass count', () => {
    const readme = read('README.md');
    expect(readme).toContain('| 3b | **Expand fixed arrays** |');
    expect(readme).not.toMatch(/6 small passes|six small, composable|\(6 nanopass passes\)/);
  });
});
