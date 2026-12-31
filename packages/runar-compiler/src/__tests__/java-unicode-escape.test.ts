import { describe, it, expect } from 'vitest';
import { parse } from '../passes/01-parse.js';
import { parseJavaSource } from '../passes/01-parse-java.js';

// javac decodes a unicode escape before it reads comments; the other lexers do not.
// What this proves, for this tier: an escape is refused at its position in the raw
// text, and an even run of backslashes and a capital U are left alone. The other
// tiers and the emitted script: conformance/negatives/java-unicode-escape-parity.test.ts.

const REFUSED: [string, number, number][] = [
  ['\\u0041', 1, 1],
  ['a\n// é\\u000a', 2, 6],
  ['// \\\\\\u000a', 1, 6],
  ['"\\uu0022"', 1, 2],
  ['// c:\\users', 1, 6],
];
const ALLOWED = ['// \\\\u000a', '// \\\\\\\\u000a', '// \\U000a', '/* \\*/', '\\'];

describe('.runar.java: a unicode escape is refused', () => {
  it.each(REFUSED)('refuses %j', (src, line, col) => {
    const want = `unicode escape (\\u) at line ${line}, column ${col} is not allowed in a .runar.java source file; write the character itself`;
    for (const r of [parse(src, 'P.runar.java'), parseJavaSource(src, 'P.runar.java')]) {
      expect(r.errors.map((e) => e.message)).toEqual([want]);
      expect(r.contract).toBeNull();
    }
  });

  it.each(ALLOWED)('does not refuse %j', (src) => {
    const messages = parse(src, 'P.runar.java').errors.map((e) => e.message);
    expect(messages.filter((m) => m.includes('unicode escape'))).toEqual([]);
  });
});
