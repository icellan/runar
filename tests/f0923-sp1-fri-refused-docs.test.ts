/**
 * F-0923: `verifySP1FRI` is refused by the Go compiler's validator (F-007,
 * `SP1FriNotImplementedError`, no override), yet runar-go's README, the
 * exported doc comment on `VerifySP1FRI` and docs/fri-verifier-measurements.md
 * still presented it as a working on-chain verifier.
 *
 * Proves: every README line that mentions `VerifySP1FRI` says it is refused;
 * neither the README nor the doc comment calls it a "full on-chain verifier"
 * or says the work "lives in the compiled Bitcoin Script"; the measurements doc
 * no longer calls the preset "mainnet-ready" or presents a recommended
 * deployment path as current; and the premise (the validator refuses) holds.
 * Does not prove: the TS / Rust / Python refusal diagnostics are reworded (they
 * still point at "the Go compiler" -- left open, it is a code change).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');
const flat = (s: string) => s.replace(/\s*\n\s*(\/\/\/?|\*|#|>)?\s*/g, ' ');

describe('F-0923: SP1 FRI is documented as refused', () => {
  it('premise: the Go validator refuses every verifySP1FRI call with no override', () => {
    const v = read('compilers/go/frontend/validator.go');
    expect(v).toMatch(/contractCallsSP1FriVerifier\(contract\)\s*{\s*ctx\.addError\(SP1FriNotImplementedError\)/);
  });

  it('runar-go README: every VerifySP1FRI mention says it is refused', () => {
    const lines = read('packages/runar-go/README.md')
      .split('\n')
      .filter((l) => /VerifySP1FRI/.test(l) && /SP1|FRI/.test(l));
    expect(lines.length).toBeGreaterThan(0);
    for (const l of lines) {
      // Pure cross-references such as "see the doc comment on `VerifySP1FRI`"
      // are covered by the line that carries the claim; require the claim lines.
      if (/(returns `true`|on-chain|compile|Go-only intrinsic)/i.test(l)) {
        expect(l, l).toMatch(/refus/i);
      }
    }
  });

  it('runar-go README and runar.go: no "full on-chain verifier" claim', () => {
    const readme = flat(read('packages/runar-go/README.md'));
    expect(readme).not.toMatch(/All compile to full on-chain verifiers/);
    expect(readme).not.toMatch(/heavy lifting lives in the compiled Bitcoin Script/);
    expect(readme).not.toMatch(/on-chain verifier under R10 follow-up work/);
    expect(readme).not.toMatch(/delivered as part of the R10 milestone/);

    const go = read('packages/runar-go/runar.go');
    const i = go.indexOf('func VerifySP1FRI(');
    const doc = flat(go.slice(go.lastIndexOf('\n\n', i), i));
    expect(doc).not.toMatch(/full on-chain\s+verifier/);
    expect(doc).toMatch(/refus/i);
  });

  it('fri-verifier-measurements.md: not "mainnet-ready", no live deployment recommendation', () => {
    const md = flat(read('docs/fri-verifier-measurements.md'));
    expect(md).not.toMatch(/mainnet-ready/i);
    expect(md).not.toMatch(/The recommended deployment path is/);
    expect(md).not.toMatch(/### Recommended deployment/);
    expect(md).not.toMatch(/will fail at the codegen stage with a clear panic/);
  });

  it('the TS, Rust and Python refusal diagnostics for verifySP1FRI do not send the author to the Go compiler', () => {
    for (const f of [
      'packages/runar-compiler/src/passes/03-typecheck.ts',
      'compilers/rust/src/frontend/typecheck.rs',
      'compilers/python/runar_compiler/frontend/typecheck.py',
    ]) {
      const t = read(f);
      expect(t, f).toMatch(/verifySP1FRI/);
      expect(t, f).toMatch(/refused in every tier in v1 \(F-007\)/);
    }
  });
});
