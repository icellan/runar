/**
 * F-1433: guide snippets the TypeScript compiler rejected
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compile } from '../packages/runar-compiler/src/index.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

describe('F-1433: guide snippets the TypeScript compiler rejected', () => {
  it('the Escrow pattern in contract-patterns.md compiles', () => {
    const doc = read('docs/contract-patterns.md');
    const src = [...doc.matchAll(/```typescript\n([\s\S]*?)```/g)]
      .map((m) => m[1]!)
      .find((b) => b.includes('class Escrow '))!;
    const r = compile(src, { fileName: 'Escrow.runar.ts' });
    expect(r.diagnostics.filter((d) => d.severity === 'error').map((d) => d.message)).toEqual([]);
  });

  it('typescript.md gives a ByteString literal the compiler accepts', () => {
    const line = read('docs/formats/typescript.md')
      .split('\n')
      .find((l) => l.startsWith('- Initializers must be literals'))!;
    const lit = /`ByteStringLiteral` \(`'([^']*)'`/.exec(line)![1]!;
    expect(lit).toMatch(/^([0-9a-fA-F]{2})*$/);
  });

  it.each([
    ['docs/formats/rust.md', 'rust', 'pub struct Directives', 'X.runar.rs'],
    ['docs/formats/rust.md', 'rust', 'pub struct FungibleToken', 'X.runar.rs'],
    ['docs/formats/java.md', 'java', 'class Directives ', 'Directives.runar.java'],
  ])('the %s %s block with "%s" compiles', (file, lang, marker, fileName) => {
    const src = read(file)
      .split('```' + lang + '\n')
      .slice(1)
      .map((b) => b.split('\n```')[0]!)
      .find((b) => b.includes(marker))!;
    const r = compile(src, { fileName });
    expect(r.diagnostics.filter((d) => d.severity === 'error').map((d) => d.message)).toEqual([]);
  });

  it('the rust.md FungibleToken keeps token_id in the script', () => {
    const src = read('docs/formats/rust.md')
      .split('```rust\n')
      .map((b) => b.split('\n```')[0]!)
      .find((b) => b.includes('pub struct FungibleToken'))!;
    const r = compile(src, { fileName: 'X.runar.rs' });
    expect(r.diagnostics.map((d) => d.message).filter((m) => m.includes('token_id') || m.includes('tokenId'))).toEqual([]);
  });
});
