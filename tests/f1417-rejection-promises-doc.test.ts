/**
 * F-1417: docs promised rejections and isolation the compiler does not provide.
 *
 * The bare-read and Rust cases compile the construct and, while it is still
 * accepted, require the matching warning. Once a compiler fix refuses the
 * construct the case stops constraining the doc, so the fix is not blocked by
 * this test. The built-in-named helper case is unconditional: F-0029 refuses
 * the bare call, and the docs must say so.
 *
 * Proves: the warnings exist while the TypeScript compiler accepts a bare
 * property read and a test-module impl block (Rust DSL); for a .runar.ts
 * private method named like a built-in, the compiler behaves as the docs say.
 * Does not prove: behaviour of the other six compilers, or that the list of
 * such constructs is complete. Iterator writes, bare property writes and the
 * Rabin bare-helper call are refused or handled now and need no warning.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { compile } from '../packages/runar-compiler/src/index.js';

const read = (p: string) => readFileSync(resolve(__dirname, '..', p), 'utf8').replace(/\s+/g, ' ');
const run = (fileName: string, src: string) => compile(src, { fileName });
const ts = (body: string, extra = '') =>
  `class C extends SmartContract { readonly a: PubKey; constructor(a: PubKey) { super(a); this.a = a; } ${extra} public u(s: Sig, k: PubKey) { ${body} } }`;

describe('F-1417: rejection promises', () => {
  it('bare property read', () => {
    if (!run('C.runar.ts', ts('assert(k === a);')).success) return;
    const doc = read('docs/formats/typescript.md');
    expect(doc).not.toMatch(/bare identifier is rejected|validator rejects bare property identifiers/);
    expect(doc).toContain('A bare read is currently accepted');
  });

  it('built-in-named private helper', () => {
    const helper = 'private checkSig(x: Sig, y: PubKey): boolean { return true; }';

    // The bare call is refused (F-0029).
    const bare = run('C.runar.ts', ts('assert(checkSig(s, this.a));', helper));
    expect(bare.success).toBe(false);
    expect(bare.diagnostics.map((d) => d.message).join('\n')).toContain(
      "Private method 'checkSig' is named like a built-in function",
    );

    // `this.checkSig` is the contract's own method: no signature check.
    const own = run('C.runar.ts', ts('assert(this.checkSig(s, this.a));', helper));
    expect(own.success).toBe(true);
    expect(own.artifact!.asm).not.toContain('OP_CHECKSIG');

    // A bare `assert` stays the built-in; the private method of that name is skipped.
    const skipped = run(
      'C.runar.ts',
      ts('assert(checkSig(s, this.a));', 'private assert(x: boolean): void {}'),
    );
    expect(skipped.success).toBe(true);
    expect(skipped.artifact!.asm).toContain('OP_CHECKSIG');

    for (const p of ['docs/formats/typescript.md', 'docs/language-reference.md']) {
      const doc = read(p);
      expect(doc, p).not.toMatch(/replaces the built-in/i);
      expect(doc, p).toContain('the compiler refuses the bare call');
      expect(doc, p).toContain('stay the built-in on a bare call');
    }
  });

  it('Rust impl block inside a test module', () => {
    const r = run(
      'C.runar.rs',
      'use runar::prelude::*;\n#[runar::contract]\npub struct C { #[readonly] pub a: Bigint }\nimpl C { pub fn u(&self, x: Bigint) { assert!(x == self.a); } }\n#[cfg(test)]\nmod tests { impl C { pub fn backdoor(&self) { assert!(true); } } }\n',
    );
    if (!r.success || !r.artifact!.abi.methods.some((m) => m.name === 'backdoor')) return;
    const doc = read('docs/formats/rust.md');
    expect(doc).toContain('becomes a spending path');
    expect(doc).not.toContain('multiple `impl` blocks for the same contract are merged in source order');
  });
});
