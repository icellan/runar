import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex } from './tier-harness.js';

// javac turns `\uXXXX` into its character before it looks for comments, strings
// or tokens (JLS 3.3). The six hand-written `.runar.java` lexers never do, so
//
//   // \u000a assertThat(x.equals(BigInteger.ONE));
//
// was a check in the Java tier (`76519d6093009c`) and a comment in the other six
// (`6093009c`). `\u002a/` closed a block comment the same way, `\u0022` closed a
// string and exposed an `@Public`, and `"16" /* \u002a\u002f , 16 /* */` turned
// the constant 16 into 22.
//
// Every tier now refuses a `.runar.java` source that holds such an escape
// anywhere, strings included, on the raw text and before any lexer runs. A
// backslash starts an escape only if an even number of backslashes stands
// directly before it; `\\u000a` is text in javac too and stays allowed. Any
// number of `u`s counts, and a malformed escape is refused (javac does as well).
//
// What this proves, per tier: the refused rows are refused with the shared
// message; the accepted rows compile to the script of the plain contract.
//
// Also here, the other characters javac drops without a word: it skips a NUL,
// another control character or DEL inside a name, and reads SUB (0x1a) as the
// end of the file. The other tiers refuse them, and the Java tier now does.
//
// Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
// rebuilt from this source (CI pins Zig 0.16.0).

const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'java-unicode-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, 'P.runar.java');
  writeFileSync(path, text);
  return path;
}

const plain = `import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import java.math.BigInteger;
import static runar.lang.Builtins.assertThat;

class P extends SmartContract {
    @Readonly BigInteger t;
    P(BigInteger t) { super(t); this.t = t; }
    @Public
    void go(BigInteger x) {
        assertThat(x.plus(new BigInteger("16")).equals(this.t));
    }
}
`;
const PLAIN_HEX = '6093009c';
const HIDDEN = 'assertThat(x.equals(BigInteger.ONE));';

const first = (stmt: string) => plain.replace('void go(BigInteger x) {', (s) => `${s} ${stmt}`);
const num = (args: string) => plain.replace('"16"', () => args);
const annotated = (a: string) => plain.replace('    @Public\n', () => `    ${a} @Public\n`);

const REFUSED: [string, string][] = [
  ['a line feed in a line comment', first(`// \\u000a ${HIDDEN}`)],
  ['a carriage return in a line comment', first(`// \\u000d ${HIDDEN}`)],
  ['several u', first(`// \\uuu000a ${HIDDEN}`)],
  ['three backslashes', first(`// \\\\\\u000a ${HIDDEN}`)],
  ['an escaped backslash, then an escape', first(`// \\u005c\\u000a ${HIDDEN}`)],
  ['text that reads as an escaped backslash, then an escape', first(`// \\\\u005c\\u000a ${HIDDEN}`)],
  ['an escaped star closing a block comment', first(`/* \\u002a/ ${HIDDEN} /* */`)],
  ['an escaped slash closing a block comment', first(`/* *\\u002f ${HIDDEN} /* */`)],
  ['an escaped slash opening a comment', first('\\u002f/ hidden')],
  ['a radix behind a block comment', num('"16" /* \\u002a\\u002f , 16 /* */')],
  ['a radix behind a line comment', num('"16" // \\u000a , 16\n')],
  ['a letter of a name', plain.replace('this.t))', 'this.\\u0074))')],
  ['a digit of a number', num('"16"').replace('new BigInteger("16")', 'BigInteger.valueOf(\\u0031\\u0036L)')],
  ['a digit in a string', num('"\\u0031\\u0036"')],
  ['a letter in a comment', first('// \\u00e9')],
  ['a malformed escape in a comment', first('// c:\\users')],
  ['an escape at the end of the file', `${plain}// \\u`],
  [
    'a quote inside a string',
    plain
      .replace('    P(', '    @Public void one(BigInteger x) { assertThat(x.equals(BigInteger.ONE)); }\n    P(')
      .replace('    @Public\n', '    @SuppressWarnings("a\\u0022) @Public @SuppressWarnings(\\u0022b")\n'),
  ],
  ['a backslash inside a string', annotated('@SuppressWarnings("a\\u005c")')],
];

/** Not an escape for javac: every tier compiles the plain contract's script. */
const ACCEPTED: [string, string][] = [
  ['no escape', plain],
  ['two backslashes', first(`// \\\\u000a ${HIDDEN}`)],
  ['four backslashes', first(`// \\\\\\\\u000a ${HIDDEN}`)],
  ['two backslashes in a block comment', first(`/* \\\\u002a/ ${HIDDEN} */`)],
  ['a capital U', first(`// \\U000a ${HIDDEN}`)],
  ['a backslash before the end of a block comment', first('/* \\*/')],
  ['two backslashes in a string', annotated('@SuppressWarnings("a\\\\u0022")')],
  ['the character itself in a comment', first('// \u00e9')],
];

const REFUSED_CHARS: [string, string][] = [
  ['NUL in a name', first('assertThat(x\u0000.equals(BigInteger.ONE));')],
  ['a control character in a name', first('assertThat(x\u0001.equals(BigInteger.ONE));')],
  ['DEL in a name', first('assertThat(x\u007f.equals(BigInteger.ONE));')],
  ['SUB, then more text', `${plain}\u001a junk`],
];

const all = (v: string) => Object.fromEntries(TIERS.map((t) => [t.id, v]));

describe('.runar.java: a unicode escape is refused in every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const [name, text] of REFUSED) {
    it(`refused: ${name}`, () => {
      const i = [...text.matchAll(/(?<!\\)(?:\\\\)*\\u/g)][0]!;
      const before = text.slice(0, i.index + i[0].length - 2);
      const line = before.split('\n').length;
      const col = before.length - before.lastIndexOf('\n');
      const want = `unicode escape (\\u) at line ${line}, column ${col} is not allowed in a .runar.java source file`;
      const path = write(text);
      const got: Record<string, string> = {};
      for (const tier of TIERS) {
        const r = judge(tier, path);
        got[tier.id] =
          r.verdict !== 'rejected'
            ? `ACCEPTED: ${compileHex(tier, path)}`
            : r.diag.includes(want)
              ? 'refused'
              : `refused with wrong diagnostic: ${r.diag.slice(-240)}`;
      }
      expect(got).toEqual(all('refused'));
    }, 900_000);
  }

  for (const [name, text] of ACCEPTED) {
    it(`compiled: ${name}`, () => {
      const path = write(text);
      const got: Record<string, string> = {};
      for (const tier of TIERS) {
        const r = judge(tier, path);
        got[tier.id] = r.verdict === 'rejected' ? `REFUSED: ${r.diag.slice(-200)}` : compileHex(tier, path);
      }
      expect(got).toEqual(all(PLAIN_HEX));
    }, 900_000);
  }

  for (const [name, text] of REFUSED_CHARS) {
    it(`refused: ${name}`, () => {
      const path = write(text);
      expect(Object.fromEntries(TIERS.map((t) => [t.id, judge(t, path).verdict]))).toEqual(all('rejected'));
    }, 900_000);
  }
});
