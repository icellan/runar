/**
 * F-1176 (CL-DOC-135): the Java `@Sighash` Javadoc said "Without the
 * annotation a public method commits to ALL|FORKID". Since D25 the compiler
 * (packages/runar-compiler continuation-binding.ts, and the Java port
 * ContinuationBinding.java) defaults the continuation methods of a stateful
 * contract whose continuation methods are all mutate-only to
 * SIGHASH_SINGLE|FORKID, and refuses an explicit pure ALL|FORKID there.
 * SINGLE commits only to the output at the input's own index, so the old
 * sentence misleads about what such a covenant commits to.
 *
 * Proves: the Javadoc on the annotation states the D25 default (SINGLE|FORKID,
 * mutate-only) and no longer states the unconditional ALL|FORKID default; the
 * ContinuationBinding.java source it describes still carries the rule.
 * Does not prove the compiler behaviour itself (covered by the D25 tests).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const sighash = readFileSync(
  join(ROOT, 'packages/runar-java/src/main/java/runar/lang/annotations/Sighash.java'),
  'utf8',
);
const javadoc = sighash.slice(0, sighash.indexOf('public @interface Sighash')).replace(/\s*\n\s*\*\s?/g, ' ');

describe('Java @Sighash Javadoc', () => {
  it('control: the compiler rule the Javadoc describes is still in ContinuationBinding.java', () => {
    const cb = readFileSync(
      join(ROOT, 'compilers/java/src/main/java/runar/compiler/passes/ContinuationBinding.java'),
      'utf8',
    ).replace(/\s*\n\s*\*\s?/g, ' ');
    expect(cb).toMatch(/mutate-only[\s\S]*default to SIGHASH_SINGLE\|FORKID/);
  });

  it('states the D25 default for mutate-only continuation methods', () => {
    expect(javadoc).toMatch(/SINGLE\|FORKID/);
    expect(javadoc).toMatch(/mutate-only/);
    expect(javadoc).toMatch(/D25/);
  });

  it('no longer says an unannotated public method unconditionally commits to ALL|FORKID', () => {
    expect(javadoc).not.toMatch(/Without the annotation a public method commits to \{@code ALL\|FORKID\}\./);
  });
});
