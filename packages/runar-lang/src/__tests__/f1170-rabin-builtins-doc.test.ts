/**
 * F-1170 (CL-DOC-039): the builtins.ts JSDoc of `verifyRabinSig` said the
 * compiler emits "modular exponentiation via OP_MUL / OP_MOD". The compiled
 * script (rabin-codegen.ts) squares once and checks
 * `(sig^2 + padding) mod pubkey == SHA-256(msg) mod pubkey` with OP_NUMEQUAL,
 * padding in [0, 65536) and sig < pubkey, reading operands as unsigned
 * little-endian integers.
 *
 * Proves: the builtins.ts JSDoc states that equation, both range gates and the
 * operand encoding, and no longer says "modular exponentiation".
 * Does not prove: that the compiled script agrees with the doc (see
 * f1172-rabin-verify-doc.test.ts for the reference-verifier vector, and
 * rabin-codegen's own coverage) or that other prose in the JSDoc is accurate.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const src = readFileSync(join(here, '../builtins.ts'), 'utf8');
const fn = src.indexOf('export function verifyRabinSig');
const doc = src.slice(src.lastIndexOf('/**', fn), fn);

describe('builtins.ts verifyRabinSig JSDoc', () => {
  it('states the additive equation, both gates and the operand encoding', () => {
    expect(fn).toBeGreaterThan(0);
    expect(doc).toMatch(/\(sig\^2 \+ padding\) mod pubkey == SHA-256\(msg\) mod pubkey/);
    expect(doc).toMatch(/0 <= padding < 65536/);
    expect(doc).toMatch(/sig < pubkey/);
    expect(doc).toMatch(/unsigned little-endian/);
    expect(doc).toMatch(/OP_NUMEQUAL/);
  });

  it('no longer calls the check modular exponentiation', () => {
    expect(doc).not.toMatch(/modular exponentiation/);
  });
});
