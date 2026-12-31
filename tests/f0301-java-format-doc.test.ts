/**
 * F-0301 (CL-DOC-083, CX-DOC-008): docs/formats/java.md showed infix
 * arithmetic and comparison on BigInteger, which javac rejects, told readers to
 * compare BigInteger values with `==` (a reference comparison in a native
 * test), imported a `runar.lang.testing` package that does not exist, and kept
 * "Phase 1" limitations that no longer hold.
 *
 * Proves: the complete contracts in the guide compile through the Rúnar
 * TypeScript frontend, no code block applies an operator to a BigInteger or
 * Bigint constant or factory, and the stale statements are gone.
 * Does not prove: that the blocks compile with javac or run under JUnit (this
 * suite has no Java toolchain).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { compile } from '../packages/runar-compiler/src/index.js';

const doc = readFileSync(resolve(__dirname, '..', 'docs/formats/java.md'), 'utf8');
const blocks = [...doc.matchAll(/```java\n([\s\S]*?)```/g)].map((m) => m[1]!);
const contracts = blocks.filter((b) => /class \w+ extends \w*SmartContract \{[\s\S]*super\(/.test(b));

describe('F-0301: Java format guide examples are valid Java', () => {
  it('has the complete contracts the guide presents', () => {
    expect(contracts.length).toBeGreaterThanOrEqual(3);
  });

  it.each(contracts.map((c) => [/class (\w+)/.exec(c)![1]!, c]))('%s compiles', (name, source) => {
    const r = compile(source, { fileName: `${name}.runar.java` });
    expect(r.diagnostics.filter((d) => d.severity === 'error').map((d) => d.message)).toEqual([]);
  });

  it('applies no operator to a BigInteger or Bigint value', () => {
    const code = blocks.join('\n');
    expect(code).not.toMatch(/(?:[+*/<>-]|[=!<>]=)\s+Big(?:Integer|int)\./);
    expect(code).not.toMatch(/\ba \* b\b|this\.count [+<>-]/);
  });

  it('drops the statements that no longer hold', () => {
    expect(doc).not.toMatch(/runar\.lang\.testing/);
    expect(doc).not.toMatch(/Phase 1/);
    expect(doc).not.toMatch(/only the Java compiler can parse/);
    expect(doc).not.toMatch(/write `==` directly/);
    expect(doc).not.toMatch(/Until then, tests instantiate/);
    expect(doc).not.toMatch(/Mock crypto functions \(`checkSig`, `verifyWOTS`, etc\.\) always return `true`/);
  });
});

// Every spelling in the guide's operator table. javac 21 accepts this same
// source against runar-java (run by hand).
const SPELLINGS = `import java.math.BigInteger;

import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.Bigint;

import static runar.lang.Builtins.assertThat;

class Spellings extends SmartContract {
    @Readonly Bigint w;
    @Readonly BigInteger j;

    Spellings(Bigint w, BigInteger j) {
        super(w, j);
        this.w = w;
        this.j = j;
    }

    @Public
    void bigintOps(Bigint a, Bigint b) {
        Bigint sum = a.plus(b).minus(a).times(b).div(b).mod(Bigint.of(7));
        Bigint bits = a.shl(Bigint.ONE).shr(Bigint.ONE).and(b).or(a).xor(b);
        assertThat(a.eq(b) || a.neq(b) || a.equals(w) || !a.equals(w));
        assertThat(a.gt(b) || a.lt(b) || a.ge(b) || a.le(b));
        assertThat(sum.equals(bits));
    }

    @Public
    void javaOps(BigInteger a, BigInteger b) {
        BigInteger sum = a.add(b).subtract(a).multiply(b).divide(b).mod(BigInteger.valueOf(7));
        BigInteger bits = a.shiftLeft(1).shiftRight(1).and(b).or(a).xor(b);
        assertThat(a.equals(b) || !a.equals(j) || a.equals(BigInteger.valueOf(7)));
        assertThat(a.compareTo(b) > 0 || a.compareTo(b) < 0 || a.compareTo(b) >= 0 || a.compareTo(b) <= 0);
        assertThat(sum.equals(bits));
    }
}
`;

describe('F-0301: every spelling in the operator table compiles', () => {
  it('Bigint and BigInteger methods', () => {
    const r = compile(SPELLINGS, { fileName: 'Spellings.runar.java' });
    expect(r.diagnostics.filter((d) => d.severity === 'error').map((d) => d.message)).toEqual([]);
  });
});

// The same finding, other guides: `check_sig` runs real ECDSA in the Rust,
// Python and Ruby packages, so the Rust guide's `mock_sig()` test panicked and
// all three guides' "always return true" sentence was false.
describe('F-0301: format guides describe the real signature checks', () => {
  const guide = (f: string) => readFileSync(resolve(__dirname, '..', 'docs/formats', f), 'utf8');

  it('the Rust test example does not pass the zero-filled mock_sig() to check_sig', () => {
    expect(guide('rust.md')).not.toMatch(/unlock\(&mock_sig\(\)/);
  });

  it.each(['rust.md', 'python.md', 'ruby.md'])('%s does not say check_sig always returns true', (f) => {
    expect(guide(f)).not.toMatch(/`check_sig`, `check_preimage`/);
  });
});
