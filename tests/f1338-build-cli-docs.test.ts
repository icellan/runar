/**
 * F-1338: build, test and CLI docs must match the commands that exist.
 *
 * Proves: artifact file names keep `.runar`, the deploy table lists every
 * option bin.ts registers, the Go build step emits the binary the suites look
 * for, and `test:all` states its two service prerequisites. Does not prove:
 * that `test:all` passes on a fresh clone.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const read = (p: string) => readFileSync(resolve(__dirname, '..', p), 'utf8');

describe('F-1338: build, test and CLI docs', () => {
  it.each(['docs/api-reference.md', 'docs/getting-started.md'])('%s names artifacts X.runar.json', (p) => {
    const names = [...read(p).matchAll(/(?:artifacts|build)\/([\w.]+)\.json/g)].map((m) => m[1]!);
    expect(names.length).toBeGreaterThan(0);
    expect(names.filter((n) => !n.endsWith('.runar'))).toEqual([]);
  });

  it('the api reference lists every `runar deploy` option', () => {
    const bin = read('packages/runar-cli/src/bin.ts');
    const block = bin.slice(bin.indexOf(".command('deploy')"), bin.indexOf('.action(deployCommand)'));
    const flags = [...block.matchAll(/ption\(\s*'(--[\w-]+)/g)].map((m) => m[1]!);
    expect(flags).toContain('--args');
    const doc = read('docs/api-reference.md');
    const section = doc.slice(doc.indexOf('### `runar deploy`'), doc.indexOf('### `runar verify`'));
    for (const f of flags) expect(section, f).toMatch(new RegExp(`^\\| \`${f}[ \`]`, 'm'));
  });

  it('README builds the Go binary under the name the suites use', () => {
    expect(read('README.md')).toContain('go build -o runar-go');
  });

  it.each(['README.md', 'CONTRIBUTING.md'])('%s states what test:all needs', (p) => {
    const row = read(p).split('\n').find((l) => l.startsWith('| `pnpm test:all` |'))!;
    expect(row).toContain('mock wallet');
    expect(row).toContain('regtest');
    expect(row).not.toMatch(/except\* the live BSV regtest node|Excludes the live regtest node/);
  });

  it('README installs the Python dev extra', () => {
    expect(read('README.md')).toContain("packages/runar-py[dev]");
  });
});
