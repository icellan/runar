/**
 * F-0311 (CL-DOC-006): the compiled SLH-DSA verifiers hash `msg` as given, which
 * is the FIPS 205 internal interface (slh_verify_internal). The docs said only
 * "FIPS 205", so a caller could expect a standard pure-mode signature over `msg`
 * to verify. It does not: pure mode signs 0x00 || len(ctx) || ctx || msg.
 *
 * Proves: (1) the compiled SHA2-128f script rejects a signature made over the
 * pure-mode wrapping of M when given M, and accepts it when given the wrapped
 * bytes; (2) the language reference, the six builtin JSDoc blocks and the nine
 * SPHINCSWallet headers say internal interface.
 * Does not prove: interoperability with a third-party pure-mode signer. The
 * wrapping here is built from the FIPS 205 definition and signed with the repo's
 * signer, whose internal interface the NIST ACVP vector test covers.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { ScriptExecutionContract } from '../packages/runar-testing/src/script-execution.js';
import { SLH_SHA2_128f, slhKeygen, slhSign } from '../packages/runar-testing/src/crypto/slh-dsa.js';

const read = (p: string) => readFileSync(resolve(__dirname, '..', p), 'utf8');
const flat = (s: string) => s.replace(/^\s*(\/\/\/?|\*|#)\s?/gm, '').replace(/\s+/g, ' ');

const SOURCE = `
class W extends SmartContract {
  readonly pubkey: ByteString;
  constructor(pubkey: ByteString) {
    super(pubkey);
    this.pubkey = pubkey;
  }
  public spend(msg: ByteString, sig: ByteString) {
    assert(verifySLHDSA_SHA2_128f(msg, sig, this.pubkey));
  }
}
`;

const WALLETS = [
  ...(
    [
      ['ts', 'ts'], ['sol', 'sol'], ['move', 'move'], ['go', 'go'], ['rust', 'rs'],
      ['python', 'py'], ['zig', 'zig'], ['ruby', 'rb'],
    ] as const
  ).map(([dir, ext]) => `examples/${dir}/sphincs-wallet/SPHINCSWallet.runar.${ext}`),
  'examples/java/src/main/java/runar/examples/sphincs-wallet/SPHINCSWallet.runar.java',
];

describe('F-0311: SLH-DSA verification is the FIPS 205 internal interface', () => {
  it('the compiled script takes the message as given, with no pure-mode wrapping', () => {
    const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
    const kp = slhKeygen(SLH_SHA2_128f, new Uint8Array(48).fill(7));
    const msg = new TextEncoder().encode('runar');
    const wrapped = new Uint8Array([0, 0, ...msg]); // pure mode, empty context
    const sig = hex(slhSign(SLH_SHA2_128f, wrapped, kp.sk));
    const c = ScriptExecutionContract.fromSource(SOURCE, { pubkey: hex(kp.pk) });
    expect(c.execute('spend', [hex(msg), sig]).success).toBe(false);
    expect(c.execute('spend', [hex(wrapped), sig]).success).toBe(true);
  }, 120000);

  it('language reference states the interface and the pure-mode bytes', () => {
    const doc = read('docs/language-reference.md');
    expect(doc).toMatch(/slh_verify_internal/);
    expect(doc).toMatch(/0x00 \|\| len\(ctx\) \|\| ctx \|\| M/);
  });

  it('each of the six builtin JSDoc blocks says internal interface', () => {
    const src = read('packages/runar-lang/src/builtins.ts');
    for (const set of ['128s', '128f', '192s', '192f', '256s', '256f']) {
      const end = src.indexOf(`export function verifySLHDSA_SHA2_${set}(`);
      const block = flat(src.slice(src.lastIndexOf('/**', end), end));
      expect(block, set).toMatch(/internal interface/);
    }
  });

  it.each(WALLETS)('%s says internal interface', (path) => {
    expect(flat(read(path))).toMatch(/internal interface \(slh_verify_internal\)/);
  });
});
