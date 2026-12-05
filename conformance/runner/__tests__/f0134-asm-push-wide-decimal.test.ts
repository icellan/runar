import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';
import { ScriptVM } from 'runar-testing';

import { buildSourceTiers, compileHex, judge, type Tier } from '../../negatives/tier-harness.js';
import { isCiEnv } from '../../env.js';

// ---------------------------------------------------------------------------
// F-0134 (AG-BUG-039, item 4): asm([push(<integer>)]) with more than 64 digits
// ---------------------------------------------------------------------------
//
// The UnsafeSmartContract escape hatch `asm({ body: [..., push(N), ...] })`
// encodes each push() literal at parse time. The Zig tier's encoder
// (encodeAsmPushLiteral in compilers/zig/src/passes/parse_ts.zig) copied the
// literal into a fixed 64-byte buffer and dropped every digit after the 64th,
// with no diagnostic. A 64-digit value overflows i64, so the truncated text
// went to the arbitrary-precision fallback and was encoded as a DIFFERENT
// number. Measured at cc97d77cb with the real CLIs: every literal of 65+
// digits (secp256k1 n and p, the BN254 field, 2^255, 2^256 - 1, 10^64, hex
// literals of 65+ decimal digits, which the lexer turns into decimal first) came out of
// Zig as a 27-byte push of its first 64 digits. ts, go, rust, python, ruby and
// java emit the correct minimal push for all of them, including a 1301-digit
// literal (a 544-byte push; no tier refuses pushes over 520 bytes, so neither
// may Zig).
//
// What this file checks, with every available tier's real `source -> hex` CLI:
//   - each tier's script for `asm({ body: [push(N), push('<bytes>'), OP_EQUAL] })`
//     equals the bytes computed here by an independent BigInt encoder
//     (script number: little-endian magnitude, sign bit in the top byte,
//     minimal push opcode), and runs to TRUE on ScriptVM (@bsv/sdk): the
//     number the script pushes is byte-equal to the expected script number.
//     Red on HEAD for zig only.
//   - control: the same script with one byte of the expected value changed
//     fails on ScriptVM, so a passing run is not vacuous.
//   - control: a decimal literal with leading zeros is refused by every tier.
//
// What it does NOT prove: fold modes (push() is encoded at parse time, before
// any fold; the asm sources in the repo were swept in both modes for F-0134);
// the other eight surfaces (none has an array-form push() body; their asm()
// takes a hex body, which was probed separately for F-0134 at 1-300 bytes on
// .runar.sol/.move/.py and is copied verbatim by all 7 tiers); ordinary bigint
// literals outside asm(), which go through a different path.

const TIERS = buildSourceTiers();
const available = TIERS.filter((t) => t.cmd !== null);
const DIR = mkdtempSync(join(tmpdir(), 'f0134-asm-push-'));
const SPAWN_TIMEOUT = 240_000;

/** Bitcoin Script number bytes, independent of every Rúnar tier. */
function scriptNum(n: bigint): number[] {
  if (n === 0n) return [];
  const neg = n < 0n;
  let m = neg ? -n : n;
  const out: number[] = [];
  while (m > 0n) {
    out.push(Number(m & 0xffn));
    m >>= 8n;
  }
  if (out[out.length - 1]! & 0x80) out.push(neg ? 0x80 : 0x00);
  else if (neg) out[out.length - 1]! |= 0x80;
  return out;
}

/** Minimal push of a byte string (length >= 2 for every value used here). */
function pushBytes(b: number[]): string {
  const len = b.length;
  let prefix: number[];
  if (len <= 75) prefix = [len];
  else if (len <= 0xff) prefix = [0x4c, len];
  else if (len <= 0xffff) prefix = [0x4d, len & 0xff, len >> 8];
  else throw new Error('unexpected push size');
  return [...prefix, ...b].map((x) => x.toString(16).padStart(2, '0')).join('');
}

const toHex = (b: number[]): string => b.map((x) => x.toString(16).padStart(2, '0')).join('');

const SECP_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const SECP_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const BN254_R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const MAX256 = (1n << 256n) - 1n;

/** [name, literal as written in the source, its value] */
const CASES: [string, string, bigint][] = [
  ['digits64', `${10n ** 64n - 1n}n`, 10n ** 64n - 1n], // control: last length that never truncated
  ['digits65', `${10n ** 64n}n`, 10n ** 64n],
  ['negDigits65', `-${10n ** 64n}n`, -(10n ** 64n)],
  ['bn254R77', `${BN254_R}n`, BN254_R],
  ['secpN78', `${SECP_N}n`, SECP_N],
  ['secpPHex', `0x${SECP_P.toString(16)}n`, SECP_P],
  ['pow255', `${1n << 255n}n`, 1n << 255n],
  ['negMax256', `-${MAX256}`, -MAX256],
  ['underscored', `${MAX256.toString().replace(/\B(?=(\d{3})+(?!\d))/g, '_')}n`, MAX256],
  ['digits1301', `${(1n << 4320n) - 1n}n`, (1n << 4320n) - 1n],
];

function source(lit: string, bytesHex: string): string {
  return `import { UnsafeSmartContract, asm } from 'runar-lang';

class Probe extends UnsafeSmartContract {
  constructor() {
    super();
  }

  public unlock() {
    asm({ body: [push(${lit}), push('${bytesHex}'), OP_EQUAL], in_arity: 0, out_arity: 1 });
  }
}
`;
}

let seq = 0;
function write(src: string): string {
  const path = join(DIR, `Probe${seq++}.runar.ts`);
  writeFileSync(path, src);
  return path;
}

const bytesOf = (hex: string): Uint8Array =>
  Uint8Array.from((hex.match(/../g) ?? []).map((x) => parseInt(x, 16)));

const runs = (lockingHex: string): boolean => new ScriptVM().execute(new Uint8Array(0), bytesOf(lockingHex)).success;

describe('F-0134: asm push() of a >64-digit integer pushes that integer (all 7 tiers, ScriptVM)', () => {
  it('every tier is built (strict in CI, ts + a peer locally)', () => {
    const missing = TIERS.filter((t) => t.cmd === null).map((t) => t.id);
    if (isCiEnv(process.env)) expect(missing).toEqual([]);
    expect(available.map((t) => t.id)).toContain('ts');
    expect(available.length).toBeGreaterThanOrEqual(2);
  });

  for (const [name, lit, value] of CASES) {
    const num = scriptNum(value);
    const path = write(source(lit, toHex(num)));
    const expected = pushBytes(num) + pushBytes(num) + '87';
    for (const tier of available) {
      it(`${tier.id}: ${name} (${value.toString().replace('-', '').length} digits) emits the exact push and runs to TRUE`, () => {
        const hex = compileHex(tier as Tier, path);
        expect(hex, `${tier.id} pushed the wrong number for ${name}`).toBe(expected);
        expect(runs(hex), `${tier.id} script for ${name} fails on ScriptVM`).toBe(true);
      }, SPAWN_TIMEOUT);
    }
  }

  it('control: the script fails on ScriptVM when the expected bytes differ by one byte', () => {
    const num = scriptNum(SECP_N);
    const wrong = [...num];
    wrong[0] = wrong[0]! ^ 0x01;
    expect(runs(pushBytes(num) + pushBytes(num) + '87')).toBe(true);
    expect(runs(pushBytes(num) + pushBytes(wrong) + '87')).toBe(false);
  });

  it('control: the scripts the Zig tier emitted at cc97d77cb (truncated push) fail on ScriptVM', () => {
    // Captured from this file's red run before the F-0134 fix (zig, bn254R77
    // and secpN78): a 27-byte push of the first 64 digits, then the correct
    // bytes, then OP_EQUAL. A contract carrying them could never be spent.
    expect(runs('1b02a76c533e64bed007e2013c682d9fbf5d890326e851a1d31b5205' +
      '20010000f093f5e1439170b97948e833285d588181b64550b829a031e1724e6430' + '87')).toBe(false);
    expect(runs('1b2f4ae33c6c8224e292224e32ce7b0613124e3d607325d47093d002' +
      '21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff00' + '87')).toBe(false);
  });

  for (const tier of available) {
    it(`${tier.id}: a decimal push() literal with leading zeros is refused`, () => {
      const { verdict } = judge(tier, write(source(`000${MAX256}`, toHex(scriptNum(MAX256)))));
      expect(verdict, `${tier.id} accepted a leading-zero decimal`).toBe('rejected');
    }, SPAWN_TIMEOUT);
  }
});
