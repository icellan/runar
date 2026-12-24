/**
 * F-1010 (CX-DOC-057): the P384Wallet documentation described HSM
 * interoperability and "commits to this specific transaction" but left two
 * parts of the signing profile implicit.
 *
 * Already documented by F-0116 (tests/f0116-p384-wallet-sha256-caveat.test.ts):
 * the digest (SHA-256, not SHA-384) and the message bytes (the DER secp256k1
 * signature plus its sighash-type byte).
 *
 * Added here:
 *  - the P-384 signature encoding: 96 raw big-endian bytes r[48] || s[48], not DER;
 *  - what "commits to the transaction" means: the contract passes `sig` to
 *    checkSig without looking at its trailing sighash-type byte, so the commitment
 *    is exactly the fields that byte's mode covers, and the P-384 key signs that
 *    byte too.
 *
 * Proves: (1) a pinned vector produced from the documented profile
 * (P-384 key from a fixed scalar, message = 71 DER bytes || 0x41, SHA-256,
 * raw r||s, compressed 49-byte key) is accepted by Node/OpenSSL AND by the
 * emitted P-384 verifier executed on the real @bsv/sdk Spend; (2) flipping the
 * trailing sighash-type byte of the message makes the same signature fail, so
 * the P-384 authorization is bound to the sighash type byte; (3) all nine
 * sources state the encoding and the sighash-coverage caveat.
 * Does not prove: anything about which sighash types a deployer should accept.
 * The vector exercises the verifier the wallet inlines, not the whole wallet
 * script (its secp256k1 half needs a real spending transaction); the compiled
 * wallet's behaviour with fresh random signatures stays covered by
 * examples/ts/p384-wallet/P384Wallet.test.ts.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { createPublicKey, createVerify } from 'node:crypto';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { emitMethod, emitVerifyECDSA_P384 } from 'runar-compiler';
import type { StackOp } from 'runar-ir-schema';
import { ScriptVM } from 'runar-testing';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

/** Strip comment leaders and collapse whitespace so wording matches however a format wraps it. */
function normalize(src: string): string {
  return src
    .split('\n')
    .map((l) => l.replace(/^\s*(\/\/\/?|\/\*\*|\*\/|\*|#)\s?/, ''))
    .join(' ')
    .replace(/\s+/g, ' ');
}

// Pinned vector. Private scalar d = 0x0102...30 (48 bytes). Message = the 71-byte
// DER secp256k1 test signature for ALICE followed by the sighash-type byte 0x41
// (SIGHASH_ALL | FORKID). Signature = OpenSSL ECDSA-with-SHA-256 over those 72
// bytes, as raw big-endian r[48] || s[48].
const MSG =
  '3045022100e2aa1265ce57f54b981ffc6a5f3d229e908d7772fceb75a50c8c2d6076313df00220607dbca2f9f695438b49eefea4e445664c740163af8b62b1373f87d50eb6441741';
const SIG =
  '20c05347c22f1370fefa0307a010ffbfee6934c4289474bde14dccfbc352d6675b931bc2431a1fbd922e69c7a05f614a9f19cd6fdafc9db6dce5a92f823a83858c6f2e94b7a2e927093c6b4db40f528bb3649fd331994dad9708bd72efd4a63e';
const PUB =
  '03c76f2283dda95cd49b0ed9e733d2904474e37216f124e13d2c9ab4cf01021c49ad9cabb3d0b97499aef2f0ab313fa028';

const blob = (hex: string) => Uint8Array.from(Buffer.from(hex, 'hex'));

function verifyOnScript(msgHex: string, sigHex: string, pkHex: string): boolean {
  const ops: StackOp[] = [
    { op: 'push', value: blob(msgHex) } as StackOp,
    { op: 'push', value: blob(sigHex) } as StackOp,
    { op: 'push', value: blob(pkHex) } as StackOp,
  ];
  emitVerifyECDSA_P384((o: StackOp) => ops.push(o));
  const { scriptHex } = emitMethod({ name: 't', ops } as never) as { scriptHex: string };
  const r = new ScriptVM().executeHex(scriptHex) as never as { stack: Uint8Array[]; error?: unknown };
  expect(r.error ?? null).toBe(null);
  const top = Buffer.from(r.stack[r.stack.length - 1]!).toString('hex');
  return top !== '' && top !== '00';
}

/** Raw r||s to DER, for the OpenSSL cross-check. */
function rawToDer(raw: string): Buffer {
  const enc = (hex: string) => {
    let b = Buffer.from(hex, 'hex');
    while (b.length > 1 && b[0] === 0 && (b[1]! & 0x80) === 0) b = b.subarray(1);
    if (b[0]! & 0x80) b = Buffer.concat([Buffer.from([0]), b]);
    return Buffer.concat([Buffer.from([0x02, b.length]), b]);
  };
  const body = Buffer.concat([enc(raw.slice(0, 96)), enc(raw.slice(96))]);
  return Buffer.concat([Buffer.from([0x30, body.length]), body]);
}

/** Compressed P-384 key to a Node public key, via the uncompressed point recovered with the curve equation. */
function p384PublicKey(compressed: string) {
  const p = BigInt('0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff');
  const b = BigInt('0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef');
  const x = BigInt('0x' + compressed.slice(2));
  const rhs = (((x * x * x - 3n * x + b) % p) + p) % p;
  let y = 1n;
  for (let e = (p + 1n) / 4n, base = rhs; e > 0n; e >>= 1n, base = (base * base) % p) if (e & 1n) y = (y * base) % p;
  if ((y & 1n) !== BigInt(parseInt(compressed.slice(0, 2), 16) & 1)) y = p - y;
  const h = (v: bigint) => Buffer.from(v.toString(16).padStart(96, '0'), 'hex').toString('base64url');
  return createPublicKey({ key: { kty: 'EC', crv: 'P-384', x: h(x), y: h(y) }, format: 'jwk' });
}

describe('F-1010: pinned P-384 wallet signing vector', () => {
  it('the documented message is the 71 DER bytes plus the sighash-type byte, the signature 96 raw bytes', () => {
    expect(MSG.length / 2).toBe(72);
    expect(MSG.slice(-2)).toBe('41');
    expect(SIG.length / 2).toBe(96);
    expect(PUB.length / 2).toBe(49);
  });

  it('OpenSSL accepts the pinned ECDSA-with-SHA-256 signature', () => {
    const v = createVerify('SHA256');
    v.update(Buffer.from(MSG, 'hex'));
    expect(v.verify(p384PublicKey(PUB), rawToDer(SIG))).toBe(true);
  });

  it('the emitted P-384 verifier accepts the pinned vector', () => {
    expect(verifyOnScript(MSG, SIG, PUB)).toBe(true);
  });

  it('the same signature fails once the trailing sighash-type byte changes', () => {
    expect(verifyOnScript(MSG.slice(0, -2) + 'c1', SIG, PUB)).toBe(false);
  });
});

const FORMATS = [
  ['ts', 'ts'], ['sol', 'sol'], ['move', 'move'], ['go', 'go'], ['rust', 'rs'],
  ['python', 'py'], ['zig', 'zig'], ['ruby', 'rb'],
] as const;
const SOURCES = [
  ...FORMATS.map(([dir, ext]) => `examples/${dir}/p384-wallet/P384Wallet.runar.${ext}`),
  'examples/java/src/main/java/runar/examples/p384-wallet/P384Wallet.runar.java',
];

describe('F-1010: P384Wallet documents the signature encoding and the sighash coverage', () => {
  it('covers all nine surface formats', () => {
    expect(SOURCES).toHaveLength(9);
  });

  for (const path of SOURCES) {
    it(`${path}: encoding and sighash-coverage statements`, () => {
      const text = normalize(read(path));
      expect(text).not.toMatch(/commits to this specific transaction/);
      expect(text).toMatch(/commits to the transaction fields its sighash type covers/);
      expect(text).toMatch(/the contract does not restrict the type byte/);
      expect(text).toMatch(/raw big-endian r\[48\] \|\| s\[48\], not DER/);
    });
  }
});
