/**
 * F-1178 (CL-DOC-151): Ruby LSP hover text and the Ruby divergence report
 * contradicted the runtime or were stale.
 *
 *   - hover said safediv/safemod "Returns 0 when b is 0"; both abort (the
 *     compiled script fails, the Ruby helper raises ZeroDivisionError);
 *   - hover typed ec_point_x / ec_point_y as ByteString and described
 *     ec_make_point's arguments as 32-byte ByteStrings, but they are Bigint;
 *   - hover called check_preimage "OP_CHECKDATASIG-based" (the compiler lowers
 *     it to an OP_PUSH_TX check against the BIP-143 preimage);
 *   - hover called `div_mod` a native method (the compiler maps `div_mod` to
 *     the `divmod` builtin; the Ruby runtime defines `divmod`);
 *   - docs/divergence/ruby.md described a four-compiler picture although the
 *     repo ships seven compilers, each with a Ruby parser.
 *
 * Proves: those phrases are gone from hover.rb, the divergence report states
 * it is a four-compiler snapshot and lists the other Ruby parsers, and the
 * Ruby runtime really does abort on a zero divisor (so the new hover text is
 * accurate). Does not prove the rest of the hover table or README (the README
 * call example is pinned by packages/runar-rb/spec/docs).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync, existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (rel: string): string => readFileSync(join(ROOT, rel), 'utf8');
const hover = read('packages/runar-rb/lib/ruby_lsp/runar/hover.rb').replace(/' \\\n\s*'/g, '');
const divergence = read('packages/runar-rb/docs/divergence/ruby.md').replace(/\s+/g, ' ');

describe('Ruby hover docs', () => {
  it('control: the Ruby runtime aborts on a zero divisor', () => {
    expect(read('packages/runar-rb/lib/runar/builtins.rb')).toMatch(/raise ZeroDivisionError.*division by zero/);
  });

  it('safediv / safemod do not claim to return 0 for a zero divisor', () => {
    expect(hover).not.toMatch(/Returns 0 when b is 0/);
  });

  it('ec_point_x / ec_point_y return Bigint and ec_make_point takes integers', () => {
    expect(hover).not.toMatch(/`ec_point_x\(p\) -> ByteString`/);
    expect(hover).not.toMatch(/`ec_point_y\(p\) -> ByteString`/);
    expect(hover).not.toMatch(/each a 32-byte ByteString/);
  });

  it('check_preimage is not described as OP_CHECKDATASIG-based', () => {
    expect(hover).not.toMatch(/OP_CHECKDATASIG/);
  });

  it('div_mod is described as the compiler alias of divmod', () => {
    expect(hover).not.toMatch(/'div_mod' => '`div_mod\(a, b\) -> Bigint` — Returns the quotient of integer division\.'/);
  });
});

describe('docs/divergence/ruby.md', () => {
  it('says it is a four-compiler snapshot and names the other Ruby parsers', () => {
    expect(divergence).toMatch(/snapshot/i);
    for (const f of [
      'compilers/zig/src/passes/parse_ruby.zig',
      'compilers/ruby/lib/runar_compiler/frontend/parser_ruby.rb',
      'compilers/java/src/main/java/runar/compiler/frontend/RbParser.java',
    ]) {
      expect(existsSync(join(ROOT, f)), f).toBe(true);
      expect(divergence, f).toContain(f.split('/').pop()!);
    }
  });
});
