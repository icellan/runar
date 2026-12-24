/**
 * F-1166: ec-crossverify.test.ts and ec-interpreter.test.ts each embedded a
 * contract named SchnorrZKP with a method verify(rPoint, s, e). It took the
 * Fiat-Shamir challenge e from the caller, never called ecOnCurve and never
 * bounded s, so it looked like the shipped examples/ts/schnorr-zkp contract
 * (which takes (rPoint, s) only, bounds s to [1, n), asserts ecOnCurve on both
 * points and derives e with hash256) while checking none of that. A reader, or
 * a coverage matrix, could take those tests as locking the verifier that ships.
 *
 * What this proves (textual): no TypeScript source under packages/runar-testing/src
 * declares a method with the 3-argument Schnorr signature (point, bigint,
 * bigint) named verify. The embedded contracts are EC-primitive cross-checks
 * and are named as such.
 *
 * What this does NOT prove: that the shipped SchnorrZKP contract is covered by
 * a test here. It is not; its own example tests do that.
 */
import { describe, it, expect } from 'vitest';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';

const SRC = resolve(__dirname, '..');

function tsFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) out.push(...tsFiles(p));
    else if (name.endsWith('.ts')) out.push(p);
  }
  return out;
}

// Built from pieces so this file does not match its own pattern.
const SIGNATURE = new RegExp(
  ['verify\\(\\s*rPoint\\s*:\\s*Point', 's\\s*:\\s*bigint', 'e\\s*:\\s*bigint\\s*\\)'].join('\\s*,\\s*'),
);

describe('F-1166 no inline Schnorr verifier in runar-testing', () => {
  it('declares no three-argument Schnorr verify method (point, bigint, bigint)', () => {
    const offenders = tsFiles(SRC).filter((f) => SIGNATURE.test(readFileSync(f, 'utf8')));
    expect(offenders.map((f) => f.slice(SRC.length + 1))).toEqual([]);
  });
});
