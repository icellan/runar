/**
 * F-1467: java.md lists every annotation the package ships
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { readdirSync } from 'node:fs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

describe('F-1467: java.md lists every annotation the package ships', () => {
  it('names each file in runar.lang.annotations in the runtime inventory and overview', () => {
    const names = readdirSync(join(ROOT, 'packages/runar-java/src/main/java/runar/lang/annotations'))
      .filter((f) => f.endsWith('.java'))
      .map((f) => '`@' + f.replace('.java', '') + '`');
    const lines = read('docs/formats/java.md').split('\n');
    for (const start of ['- **Annotations:**', 'The Java format lets you write']) {
      const line = lines.find((l) => l.startsWith(start))!;
      for (const n of names) expect(line, `${start} ${n}`).toContain(n);
    }
  });
});
