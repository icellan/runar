/**
 * F-0231 (AG-BUG-056): the conformance / parity runners that drive the Java
 * tier named its fat-JAR with the release version baked in
 * (`java-sdk-driver-1.0.0-rc.1-all.jar`, `runar-java-compiler-1.0.0-rc.1.jar`).
 * `scripts/bump-version.sh` rewrites only sdk-output/runner/sdk-runner.ts, so
 * after a `1.0.0` bump:
 *   - conformance/sdk-vertical/runner/sdk-tools.ts looked for a jar that no
 *     longer exists and tried to rebuild/ran a missing path;
 *   - tests/java-bare-field-reference-parity.test.ts dropped the Java tier
 *     silently (its anti-vacuity floor of 5 still passes with 6 tiers).
 *
 * What this proves: the two un-bumped consumers resolve whatever versioned jar
 * is on disk (a `1.0.0` jar, with no `rc.1` anywhere), never pick a
 * -sources/-javadoc/-plain companion, and no un-bumped runner source still
 * carries a versioned jar literal.
 * What it does not prove: that gradle can build the jar, or that the jar runs.
 * sdk-output/runner/sdk-runner.ts keeps its literal on purpose: bump-version.sh
 * rewrites AND `--check`s it (tests/r211-version-check-coverage.test.ts pins
 * that), so it is allowed here and excluded from the literal scan.
 */
import { describe, it, expect, afterEach } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, readFileSync, utimesSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildSdkTools } from '../conformance/sdk-vertical/runner/sdk-tools.js';
import { findVersionedJar } from '../conformance/find-jar.js';

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');

let scratch: string | undefined;
afterEach(() => {
  if (scratch) rmSync(scratch, { recursive: true, force: true });
  scratch = undefined;
});

function touch(path: string, mtime?: Date): void {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, 'x\n');
  if (mtime) utimesSync(path, mtime, mtime);
}

describe('F-0231: Java jar lookup does not bake in the release version', () => {
  it('sdk-vertical sdk-tools resolves the java-driver jar of a 1.0.0 build', () => {
    scratch = mkdtempSync(join(tmpdir(), 'f0231-'));
    const jar = join(scratch, 'java-driver', 'build', 'libs', 'java-sdk-driver-1.0.0-all.jar');
    touch(jar);
    const java = buildSdkTools(scratch).find((t) => t.name === 'java')!;
    expect(java.args('in.json')).toEqual(['-jar', jar, 'in.json']);
    expect(java.preBuild, 'an existing 1.0.0 jar must not trigger a rebuild').toBeUndefined();
  });

  it('findVersionedJar picks the compiler jar of any version and ignores companions', () => {
    scratch = mkdtempSync(join(tmpdir(), 'f0231-'));
    const libs = join(scratch, 'libs');
    touch(join(libs, 'runar-java-compiler-1.0.0-sources.jar'));
    touch(join(libs, 'runar-java-compiler-1.0.0-javadoc.jar'));
    expect(findVersionedJar(libs, 'runar-java-compiler-', '.jar')).toBeNull();
    const jar = join(libs, 'runar-java-compiler-1.0.0.jar');
    touch(jar);
    expect(findVersionedJar(libs, 'runar-java-compiler-', '.jar')).toBe(jar);
  });

  it('findVersionedJar prefers the newest build when several versions are present', () => {
    scratch = mkdtempSync(join(tmpdir(), 'f0231-'));
    const libs = join(scratch, 'libs');
    touch(join(libs, 'runar-java-compiler-1.0.0-rc.1.jar'), new Date('2020-01-01T00:00:00Z'));
    const fresh = join(libs, 'runar-java-compiler-1.0.0.jar');
    touch(fresh, new Date('2021-01-01T00:00:00Z'));
    expect(findVersionedJar(libs, 'runar-java-compiler-', '.jar')).toBe(fresh);
  });

  it('findVersionedJar returns null for a missing directory', () => {
    expect(findVersionedJar('/nonexistent-f0231', 'runar-java-compiler-', '.jar')).toBeNull();
  });

  it('no un-bumped runner/test source carries a versioned java jar literal', () => {
    const files = [
      'conformance/sdk-vertical/runner/sdk-tools.ts',
      'conformance/sdk-output/runner/sdk-runner-stale-tool.test.ts',
      'tests/java-bare-field-reference-parity.test.ts',
    ];
    const literal = /(java-sdk-driver|runar-java-compiler)-\d+\.\d+\.\d+[^'"`\s]*\.jar/;
    const offenders = files.filter((f) => literal.test(readFileSync(join(repoRoot, f), 'utf8')));
    expect(offenders).toEqual([]);
  });
});
