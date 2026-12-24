/**
 * F-0116 (CL-DOC-004): `verifyECDSA_P256` and `verifyECDSA_P384` hash their
 * first argument with OP_SHA256 in all seven compilers
 * (`p256-p384-codegen.ts#cEmitVerifyECDSA`, step 1): e = the full 32-byte
 * SHA-256 digest of the message bytes as a big-endian unsigned integer, with
 * no truncation and no SHA-384 path. SHA-384 is SHA-512-based and has no
 * opcode in Bitcoin Script (#137).
 *
 * The P384Wallet example header told deployers that "a FIPS-140 validated HSM
 * (which often speaks P-384) can gate Bitcoin spending" and said nothing about
 * the hash. A signer that uses the standard SHA384withECDSA /
 * ecdsa-with-SHA384 algorithm produces signatures this contract can never
 * accept. Funding the wallet with such a key leaves an output with no
 * spendable path.
 *
 * The Java P256Wallet header separately claimed that a browser WebAuthn key
 * can gate spending; the other eight P256Wallet headers already say it cannot
 * (an authenticator never signs caller-chosen bytes).
 *
 * Proves: every P384Wallet source in all nine formats carries the SHA-256 /
 * SHA-384 caveat and says what the signer must sign; all nine P256Wallet
 * headers carry the "WebAuthn cannot" wording; the language reference states
 * the hash for both verifiers; spec/grammar.md does not name the first
 * argument `msgHash` (it is hashed again, so a caller passing a digest gets a
 * double hash checked).
 * Does not prove: anything about the codegen, which is unchanged on purpose.
 * The executed behaviour (a SHA-384 signature is rejected, a pre-hashed
 * message is rejected) is pinned separately in
 * packages/runar-testing/src/__tests__/p256-p384-ecdsa-verify.test.ts.
 * Whether to add a SHA-384 verifier is a user decision (AG-BUG-032).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

/**
 * Strip comment leaders (`//`, `///`, ` * `, `#`, `/**`, `*\/`) and collapse
 * whitespace, so a phrase matches however the format wraps its comments.
 */
function normalize(src: string): string {
  return src
    .split('\n')
    .map((l) => l.replace(/^\s*(\/\/\/?|\/\*\*|\*\/|\*|#)\s?/, ''))
    .join(' ')
    .replace(/\s+/g, ' ');
}

const FORMATS = [
  ['ts', 'ts'],
  ['sol', 'sol'],
  ['move', 'move'],
  ['go', 'go'],
  ['rust', 'rs'],
  ['python', 'py'],
  ['zig', 'zig'],
  ['ruby', 'rb'],
] as const;

const P384_WALLETS = [
  ...FORMATS.map(([dir, ext]) => `examples/${dir}/p384-wallet/P384Wallet.runar.${ext}`),
  'examples/java/src/main/java/runar/examples/p384-wallet/P384Wallet.runar.java',
];
const P256_WALLETS = [
  ...FORMATS.map(([dir, ext]) => `examples/${dir}/p256-wallet/P256Wallet.runar.${ext}`),
  'examples/java/src/main/java/runar/examples/p256-wallet/P256Wallet.runar.java',
];

describe('F-0116: P384Wallet discloses that verifyECDSA_P384 hashes with SHA-256', () => {
  it('covers all nine surface formats', () => {
    expect(P384_WALLETS).toHaveLength(9);
    expect(P256_WALLETS).toHaveLength(9);
  });

  for (const path of P384_WALLETS) {
    it(`${path}: header carries the SHA-256 / SHA-384 caveat`, () => {
      const text = normalize(read(path));
      expect(text).toMatch(/verifyECDSA_P384 hashes the message with SHA-256, not SHA-384/);
      expect(text).toMatch(/SHA384withECDSA \/ ecdsa-with-SHA384 signatures never verify/);
      // The signer instruction, so the caveat is actionable and does not
      // invite a double hash.
      expect(text).toMatch(/ECDSA-with-SHA-256 \(SHA256withECDSA\) on the P-384 key/);
      expect(text).toMatch(/do not pre-hash/);
    });
  }

  for (const path of P256_WALLETS) {
    it(`${path}: header does not advertise WebAuthn as a working signer`, () => {
      const text = normalize(read(path));
      expect(text).not.toMatch(/WebAuthn key \(which speaks P-256\) can gate/);
      expect(text).toMatch(/WebAuthn \/ passkey authenticator cannot/);
    });
  }

  it('docs/language-reference.md: both verifier rows state the SHA-256 hash', () => {
    const lines = read('docs/language-reference.md').split('\n');
    for (const fn of ['verifyECDSA_P256', 'verifyECDSA_P384']) {
      const row = lines.find((l) => l.startsWith(`| \`${fn}\` | \`(msg, sig, pubkey)`));
      expect(row, `${fn} table row`).toBeDefined();
      expect(row).toMatch(/SHA-256\(msg\)/);
    }
  });

  it('spec/grammar.md: the verifier first argument is `msg`, not `msgHash`', () => {
    const lines = read('spec/grammar.md')
      .split('\n')
      .filter((l) => /'verifyECDSA_P(256|384)'/.test(l));
    expect(lines).toHaveLength(2);
    for (const l of lines) {
      expect(l).not.toMatch(/msgHash/);
      expect(l).toMatch(/\(msg: ByteString,/);
    }
  });
});
