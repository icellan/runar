/**
 * F-1970: rust.md documents that a 0x literal is a ByteString
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compile } from '../packages/runar-compiler/src/index.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

describe('F-1970: rust.md documents that a 0x literal is a ByteString', () => {
  const rs = (cond: string) => `use runar::prelude::*;
#[runar::contract]
pub struct M { #[readonly] pub m: ByteString }
impl M {
  pub fn go(&self) { assert!(${cond}); }
}
`;

  it('the 0x literal compiles to the same script as to_byte_string', () => {
    const a = compile(rs('0x006a == self.m'), { fileName: 'M.runar.rs' });
    const b = compile(rs('to_byte_string("006a") == self.m'), { fileName: 'M.runar.rs' });
    expect(a.success).toBe(true);
    expect(a.scriptHex).toBe(b.scriptHex);
  });

  it('rust.md says so and does not call to_byte_string the only spelling', () => {
    const doc = read('docs/formats/rust.md');
    expect(doc).toContain('`0x006a`');
    expect(doc).not.toContain('it is also the ONLY spelling available');
  });
});
