import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex } from './tier-harness.js';

// F-0426 (CL-BUG-155) — an escape in a string literal of .runar.rs, .runar.rb
// or .runar.zig is never read as hex digits, in any tier.
//
// The defect: several lexers dropped the backslash and kept the next character,
// so "a\bcd" compiled as the bytes ab cd and "\0\0" (two NUL characters) as the
// one byte 00. Measured before the fix: .rs in TS and Ruby; .rb in every tier
// but Zig; .zig in TS, Go, Rust, Python and Java. The other tiers kept the
// backslash and refused the literal, so the tiers also disagreed.
//
// The second half: a .runar.java string literal outside fromHex("...") and
// asm("...", ...) is text in Java, so `b.equals("0000")` is never true there.
// TS, Go, Rust, Zig and Ruby compiled a comparison with the bytes 00 00; Java
// and Python refused it.
//
// What it does NOT decide: a bare literal without an escape in .runar.rs,
// .runar.rb and .runar.py is still read as hex, as before.
//
// Locally the .runar.java rows fail on the Zig tier until
// compilers/zig/zig-out/bin/runar-zig is rebuilt from this source (CI pins Zig
// 0.16.0).

const TIERS = buildSourceTiers();
const all = (v: string) => Object.fromEntries(TIERS.map((t) => [t.id, v]));

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0426-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(ext: string, text: string): string {
  const path = join(mkdtempSync(join(dir, `c${n++}-`)), `Probe.runar.${ext}`);
  writeFileSync(path, text);
  return path;
}

const rs = (lit: string) => `use runar::prelude::*;
#[runar::contract]
pub struct Probe { #[readonly] pub h: ByteString }
impl Probe { pub fn unlock(&self, b: ByteString) { assert!(b == ${lit}); } }
`;
const rb = (lit: string) => `require 'runar'
class Probe < Runar::SmartContract
  prop :h, ByteString
  def initialize(h)
    super(h)
    @h = h
  end
  runar_public b: ByteString
  def unlock(b)
    assert b == ${lit}
  end
end
`;
const zig = (lit: string) => `const runar = @import("runar");
pub const Probe = struct {
    pub const Contract = runar.SmartContract;
    h: runar.ByteString,
    pub fn init(h: runar.ByteString) Probe { return .{ .h = h }; }
    pub fn unlock(self: *const Probe, b: runar.ByteString) void { runar.assert(runar.bytesEq(b, runar.hexToBytes(${lit}))); }
};
`;
const ts = (lit: string) => `import { SmartContract, assert, ByteString } from 'runar-lang';
class Probe extends SmartContract {
  constructor() { super(); }
  public unlock(b: ByteString) { assert(b === ${lit}); }
}
`;
const java = (stmt: string, base = 'SmartContract', helper = '') => `import runar.lang.${base};
import runar.lang.annotations.Public;
import runar.lang.types.ByteString;
import static runar.lang.Builtins.*;
class Probe extends ${base} {
    ${helper}
    @Public
    void unlock(ByteString b) { ${stmt} }
}
`;

const SURFACES: [string, (lit: string) => string, string[]][] = [
  ['rs', rs, ['"']],
  ['rb', rb, ['"', "'"]],
  ['zig', zig, ['"']],
];

/** Escapes as they stand in the source. Each is even in length without its backslash. */
const ESCAPED = ['a\\bcd', '\\0\\0', '\\ab', 'ab\\cd', '\\x41', '\\\\', '\\"ab'];

describe('F-0426: a string escape is never read as hex digits', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const [ext, src, quotes] of SURFACES) {
    for (const q of quotes) {
      it(`.runar.${ext}: ${q}abcd${q} compiles`, () => {
        const path = write(ext, src(`${q}abcd${q}`));
        expect(Object.fromEntries(TIERS.map((t) => [t.id, compileHex(t, path)]))).toEqual(all('02abcd87'));
      }, 900_000);

      for (const body of ESCAPED) {
        it(`.runar.${ext}: ${q}${body}${q} is refused as a ByteString literal`, () => {
          const path = write(ext, src(`${q}${body}${q}`));
          const got = Object.fromEntries(
            TIERS.map((t) => {
              const r = judge(t, path);
              return [t.id, r.verdict !== 'rejected' ? `ACCEPTED: ${compileHex(t, path)}` : r.diag.includes(`ByteString literal '${body}'`) ? 'refused' : r.diag.slice(-240)];
            }),
          );
          expect(got).toEqual(all('refused'));
        }, 900_000);
      }
    }
  }
});

describe('F-0426: a bare .runar.java string literal is refused', () => {
  for (const stmt of ['assertThat(b.equals("0000"));', 'assertThat(b.equals(""));', 'ByteString c = "00"; assertThat(b.equals(c));', 'assertThat(len("0000") == 2);']) {
    it(stmt, () => {
      const path = write('java', java(stmt));
      const got = Object.fromEntries(
        TIERS.map((t) => {
          const r = judge(t, path);
          return [t.id, r.verdict !== 'rejected' ? `ACCEPTED: ${compileHex(t, path)}` : r.diag.includes('bare String literals are not allowed') ? 'refused' : r.diag.slice(-240)];
        }),
      );
      expect(got).toEqual(all('refused'));
    }, 900_000);
  }

  // The contract's own method of that name is not the intrinsic.
  for (const [helper, stmt, base] of [
    ['private boolean asm(ByteString x) { return x.equals(x); }', 'assertThat(this.asm("0000"));', 'SmartContract'],
    ['private boolean asm(ByteString x) { return x.equals(x); }', 'assertThat(asm("0000"));', 'UnsafeSmartContract'],
    ['private ByteString fromHex(ByteString x) { return x; }', 'assertThat(b.equals(this.fromHex("0000")));', 'SmartContract'],
    ['private ByteString fromHex(ByteString x) { return x; }', 'assertThat(b.equals(fromHex("0000")));', 'SmartContract'],
    ['private ByteString fromHex(ByteString x) { return x; }', 'assertThat(b.equals((this).fromHex("0000")));', 'SmartContract'],
    ['private ByteString asm(ByteString x) { return x; }', 'assertThat(b.equals((this).asm("0000")));', 'SmartContract'],
    ['private ByteString fromHex(ByteString x, ByteString y) { return x; }', 'assertThat(b.equals(this.fromHex("0000", b)));', 'SmartContract'],
    ['private ByteString fromHex(ByteString x, ByteString y) { return x; }', 'assertThat(b.equals((this).fromHex("0000", b)));', 'SmartContract'],
    ['private ByteString fromHex(ByteString x, ByteString y) { return x; }', 'assertThat(b.equals(b.fromHex("0000", b)));', 'SmartContract'],
    ['private ByteString fromHex(ByteString x) { return x; }', 'assertThat(b.equals(b.fromHex("0000" + b)));', 'SmartContract'],
    ['', 'assertThat(b.equals(ByteString.fromHex("00", "11")));', 'SmartContract'],
  ] as const) {
    it(`own method: ${stmt}`, () => {
      const path = write('java', java(stmt, base, helper));
      const got = Object.fromEntries(
        TIERS.map((t) => {
          const r = judge(t, path);
          return [t.id, r.verdict !== 'rejected' ? `ACCEPTED: ${compileHex(t, path)}` : /bare String literals are not allowed|fromHex\("..."\) is only supported|asm\(/.test(r.diag) ? 'refused' : r.diag.slice(-240)];
        }),
      );
      expect(got).toEqual(all('refused'));
    }, 900_000);
  }

  it('fromHex("...") and asm("...", ...) still compile', () => {
    const hex = (path: string) => Object.fromEntries(TIERS.map((t) => [t.id, compileHex(t, path)]));
    expect(hex(write('java', java('assertThat(b.equals(ByteString.fromHex("0000")));')))).toEqual(all('02000087'));
    expect(hex(write('java', java('assertThat(b.equals(ByteString.fromHex("00"))); asm("51", 0, 1);', 'UnsafeSmartContract')))).toEqual(all('01008851'));
  }, 900_000);
});

describe('F-0426: a .runar.ts string escape is never decoded', () => {
  for (const body of ['8\\8ac', '\\x388ac', '88a\\c', '88\\u0061c']) {
    it(`'${body}' is refused`, () => {
      const path = write('ts', ts(`'${body}'`));
      const got = Object.fromEntries(
        TIERS.map((t) => [t.id, judge(t, path).verdict === 'rejected' ? 'refused' : `ACCEPTED: ${compileHex(t, path)}`]),
      );
      expect(got).toEqual(all('refused'));
    }, 900_000);
  }
});
