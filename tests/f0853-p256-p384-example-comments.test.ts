/**
 * F-0853: stale prose in the P-256 / P-384 example sources.
 *
 * - The encode-negate fixtures cited conformance/p256_encode_negate_execution_test.go
 *   and conformance/p384_encode_negate_execution_test.go; the one real file is
 *   conformance/p256_p384_encode_negate_execution_test.go.
 * - P384Primitives.test.ts said the interpreter's P-384 ops "are mocked to zero
 *   bytes"; they are real (interpreter.ts `nistAddImpl` / `nistMulImpl`).
 * - P256Primitives.test.ts said the peer Zig/Go suites keep the fixture at
 *   frontend coverage; the Go suite runs real P-256 scalars.
 * - The Java P256Wallet header once said a browser WebAuthn key can gate
 *   spending (the verifier is fed the raw secp256k1 signature bytes, which a
 *   WebAuthn authenticator never signs); the "~200 KB" / "~500 KB" verifier
 *   sizes were also wrong. Both are pinned here so they cannot return.
 *
 * Proves: every `conformance/*` path cited in those sources exists; the two
 * false test comments are gone; no P-256/P-384 wallet source quotes the old
 * sizes; every P256Wallet format says a WebAuthn authenticator cannot sign the
 * contract's message.
 * Does not prove: that the prose is otherwise accurate, or that the measured
 * wallet sizes quoted in the P384Wallet headers are current.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync, existsSync, readdirSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');
/** Source text with comment wrapping (newline + leader) collapsed to one space. */
const flat = (s: string) => s.replace(/\s*\n\s*(\/\/\/?|\*|#)?\s*/g, ' ');

describe('F-0853: P-256 / P-384 example prose', () => {
  for (const f of [
    'examples/ts/p256-encode-negate/P256EncodeNegate.runar.ts',
    'examples/ts/p384-encode-negate/P384EncodeNegate.runar.ts',
  ]) {
    it(`${f}: every cited conformance file exists`, () => {
      const cited = [...read(f).matchAll(/conformance\/[\w./-]+\.go/g)].map((m) => m[0]);
      expect(cited.length).toBeGreaterThan(0);
      for (const c of cited) expect(existsSync(join(ROOT, c)), `${f} cites missing ${c}`).toBe(true);
    });
  }

  it('P384Primitives.test.ts does not claim the interpreter mocks P-384', () => {
    expect(flat(read('examples/ts/p384-primitives/P384Primitives.test.ts'))).not.toMatch(/mocked to zero bytes/);
  });

  it('P256Primitives.test.ts does not claim the Go suite stays at frontend coverage', () => {
    expect(flat(read('examples/ts/p256-primitives/P256Primitives.test.ts'))).not.toMatch(
      /Zig\/Go suites also keep this fixture at frontend coverage/,
    );
  });

  it('no P-256/P-384 wallet source quotes the old 200 KB / 500 KB verifier sizes', () => {
    for (const tree of readdirSync(join(ROOT, 'examples'), { withFileTypes: true })) {
      if (!tree.isDirectory()) continue;
      for (const dir of ['p256-wallet', 'p384-wallet']) {
        const d = join(ROOT, 'examples', tree.name, ...(tree.name === 'java' ? ['src/main/java/runar/examples'] : []), dir);
        if (!existsSync(d)) continue;
        for (const f of readdirSync(d)) {
          if (!f.includes('.runar.')) continue;
          expect(readFileSync(join(d, f), 'utf8'), `${d}/${f}`).not.toMatch(/(~|\b)(200|500) KB/);
        }
      }
    }
  });

  it('every P256Wallet format says a WebAuthn authenticator cannot sign the checked message', () => {
    let seen = 0;
    for (const tree of readdirSync(join(ROOT, 'examples'), { withFileTypes: true })) {
      if (!tree.isDirectory()) continue;
      const d = join(ROOT, 'examples', tree.name, ...(tree.name === 'java' ? ['src/main/java/runar/examples'] : []), 'p256-wallet');
      if (!existsSync(d)) continue;
      for (const f of readdirSync(d)) {
        if (!f.startsWith('P256Wallet.runar.')) continue;
        seen++;
        const t = flat(readFileSync(join(d, f), 'utf8'));
        expect(t, `${d}/${f}`).toMatch(/WebAuthn[^.]*authenticator cannot/);
      }
    }
    expect(seen).toBeGreaterThanOrEqual(9);
  });
});
