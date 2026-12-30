/**
 * F-1433 follow-up: guides taught an escrow with four single-signature methods,
 * which either party could empty alone.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { compile } from '../packages/runar-compiler/src/index.js';

const ROOT = resolve(__dirname, '..');
const read = (p: string) => readFileSync(resolve(ROOT, p), 'utf8');

describe('F-1433: escrow guides require two signatures per path', () => {
  it.each([
    ['docs/formats/rust.md', 'rust', 'pub struct Escrow', 'Escrow.runar.rs'],
    ['docs/formats/go.md', 'go', 'type Escrow struct', 'Escrow.runar.go'],
    ['docs/contract-patterns.md', 'typescript', 'class Escrow ', 'Escrow.runar.ts'],
  ])('the %s snippet compiles with two signatures per method', (file, lang, marker, fileName) => {
    const src = read(file)
      .split('```' + lang + '\n')
      .slice(1)
      .map((b) => b.split('\n```')[0]!)
      .find((b) => b.includes(marker))!;
    const r = compile(src, { fileName });
    expect(r.diagnostics.filter((d) => d.severity === 'error').map((d) => d.message)).toEqual([]);
    const methods = r.artifact!.abi.methods.filter((m) => m.isPublic);
    expect(methods.map((m) => m.params.map((p) => p.type))).toEqual([['Sig', 'Sig'], ['Sig', 'Sig']]);
  });

  it.each(['docs/formats/rust.md', 'docs/formats/go.md', 'docs/contract-patterns.md'])('%s states the caveats', (f) => {
    const doc = read(f);
    expect(doc).toContain('distinct and independently controlled');
    expect(doc).toContain('There is no timeout');
  });

  it('integration-guide.md and README.md describe the two-method example', () => {
    expect(read('docs/integration-guide.md')).not.toContain('releaseByArbiter');
    expect(read('README.md')).toContain('| [Escrow](examples/ts/escrow/) | Multi-party authorization | No | Yes (2 paths) |');
  });
});
