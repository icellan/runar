/**
 * R-222 / R-242 (CL-GAP-079, CL-GAP-094): `maxStackDepth` is computed from the
 * compiler's stack MODEL, and the delegated codegen modules — crypto, and the
 * unrolled math intrinsics — emit through a callback that never touches the
 * model. So the 800-item bound is enforced against a number that systematically
 * understates the real runtime depth.
 *
 * The reviewers found the same gap independently in the Go and Python tiers and
 * listed the blind spots: reverseBytes (520 iterations), pow (32), sqrt (16),
 * gcd (256), log2 (64), the Groth16 preamble, and ~18 delegated modules.
 *
 * "Emits hundreds of ops the model never sees" is true and is not the same claim
 * as "exceeds the real limit": an unrolled loop can run for 520 iterations with
 * a working set of three items. Whether the gap is REACHABLE is a question about
 * depth, and it is answerable — the ScriptVM steps one opcode at a time, so the
 * real peak is observable.
 *
 * This test measures it: for each blind spot, compile, spend, step the whole
 * script, and record the true peak against what the artifact claims. It asserts
 * the property that actually matters — the real peak stays under the consensus
 * element limit — and prints both numbers so the size of the model's blind spot
 * is a measured number in the record rather than an adjective.
 */

import { describe, it, expect } from 'vitest';
import { compile } from 'runar-compiler';
import { ScriptVM } from 'runar-testing';
import { PrivateKey, BigNumber } from '@bsv/sdk';

/** The bound the compiler enforces against its model. */
const MODEL_BOUND = 800;
/** The engine's element limit (main + alt), the thing that actually aborts. */
const VM_ELEMENT_LIMIT = 1000;

function contract(body: string, imports: string): string {
  return `
import { SmartContract, assert, ${imports} } from 'runar-lang';

class DepthProbe extends SmartContract {
  readonly expected: bigint;

  constructor(expected: bigint) {
    super(expected);
    this.expected = expected;
  }

  public unlock(x: bigint) {
    ${body}
  }
}
`;
}

/** Minimal Bitcoin Script number encoding (little-endian sign-magnitude). */
function scriptNum(n: bigint): string {
  if (n === 0n) return '';
  const neg = n < 0n;
  let m = neg ? -n : n;
  const bytes: number[] = [];
  while (m > 0n) {
    bytes.push(Number(m & 0xffn));
    m >>= 8n;
  }
  if (bytes[bytes.length - 1]! & 0x80) bytes.push(neg ? 0x80 : 0x00);
  else if (neg) bytes[bytes.length - 1]! |= 0x80;
  return bytes.map((b) => b.toString(16).padStart(2, '0')).join('');
}

/** A minimal push of raw bytes (hex), as a spender's unlocking script would carry. */
function pushBytes(hex: string): string {
  const len = hex.length / 2;
  if (len === 0) return '00';
  if (len === 1) {
    const v = parseInt(hex, 16);
    if (v >= 1 && v <= 16) return (0x50 + v).toString(16);
    if (v === 0x81) return '4f';
  }
  if (len < 0x4c) return len.toString(16).padStart(2, '0') + hex;
  if (len <= 0xff) return '4c' + len.toString(16).padStart(2, '0') + hex;
  return '4d' + (len & 0xff).toString(16).padStart(2, '0') + (len >> 8).toString(16).padStart(2, '0') + hex;
}

const pushNum = (n: bigint): string => pushBytes(scriptNum(n));

function hex32(n: bigint): string {
  return n.toString(16).padStart(64, '0');
}

// F-0102: every case below is a SATISFYING spend, and every case asserts the
// run reached the last byte of the locking script with no error and a truthy
// top. Before this, the unlocking scripts were 1-byte pushes of 1 against a
// constructor placeholder: ecMul aborted at locking pc 4 after 7 steps (a
// 1-byte "Point" fails the on-curve VERIFY before the ladder); pow, sqrt, gcd
// and reverseBytes ran to the end but ended on a FALSE final assert; and log2
// passed only by coincidence (log2(1) = 0 = the placeholder). Nothing checked.
//
// What this proves: each probe's full script executes to completion on real
// inputs (ecMul: 7G and a 256-bit scalar, 125,908 steps), the result matches
// an independent oracle, and the observed peak is below the engine limit.
// What it does NOT prove: that these inputs are the depth-WORST case for
// each primitive. The peak is measured on one input per probe; a data-
// dependent branch could still reach a deeper stack on another input.
//
// Off-chain oracles for the expected values. Each case is satisfied, so the
// script must run to its final opcode and leave a truthy top (F-0102).
const POW_X = (1n << 20n) + 1n;
const SQRT_ROOT = (1n << 50n) + 3n;
const GCD_X = 6n * ((1n << 61n) + 1n); // gcd with 12 is 6, after a non-trivial chain
function gcdRef(a: bigint, b: bigint): bigint {
  while (b !== 0n) [a, b] = [b, a % b];
  return a;
}
const LOG2_X = (1n << 200n) + 12345n;
// 520 bytes, the consensus push limit and the size the unrolled loop is built for.
const REV_X = Array.from({ length: 520 }, (_, i) => ((i * 37 + 11) & 0xff).toString(16).padStart(2, '0')).join('');
const REV_EXPECTED = REV_X.match(/../g)!.reverse().join('');
// ecMul: a real on-curve point P = 7G and a full-width scalar (top bit set, < n),
// so all 256 ladder iterations do real work. Expected value from @bsv/sdk, an
// implementation independent of the compiler under test.
const EC_P_POINT = new PrivateKey(7).toPublicKey();
const EC_K = 0xfedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210n;
const EC_POINT_HEX =
  hex32(BigInt('0x' + EC_P_POINT.getX().toString(16))) +
  hex32(BigInt('0x' + EC_P_POINT.getY().toString(16)));
const EC_EXPECTED_X = BigInt(
  '0x' + EC_P_POINT.mul(new BigNumber(EC_K.toString(16), 16)).getX().toString(16),
);

const BLIND_SPOTS: Array<{
  name: string;
  src: string;
  unlocking: string;
  constructorArgs: Record<string, bigint | string>;
}> = [
  {
    name: 'pow (32 unrolled multiplies)',
    src: contract('assert(pow(x, 10n) === this.expected);', 'pow'),
    unlocking: pushNum(POW_X),
    constructorArgs: { expected: POW_X ** 10n },
  },
  {
    name: 'sqrt (16 Newton iterations)',
    src: contract('assert(sqrt(x) === this.expected);', 'sqrt'),
    unlocking: pushNum(SQRT_ROOT * SQRT_ROOT),
    constructorArgs: { expected: SQRT_ROOT },
  },
  {
    name: 'gcd (256 iterations)',
    src: contract('assert(gcd(x, 12n) === this.expected);', 'gcd'),
    unlocking: pushNum(GCD_X),
    constructorArgs: { expected: gcdRef(GCD_X, 12n) },
  },
  {
    name: 'log2 (exact encoding read, N-103)',
    src: contract('assert(log2(x) === this.expected);', 'log2'),
    unlocking: pushNum(LOG2_X),
    constructorArgs: { expected: BigInt(LOG2_X.toString(2).length - 1) },
  },
  // The crypto delegates are the larger half of the claim: every one emits
  // through a callback the stack model never sees.
  {
    name: 'reverseBytes (520 unrolled iterations)',
    src: `
import { SmartContract, assert, reverseBytes } from 'runar-lang';

class DepthProbe extends SmartContract {
  readonly expected: ByteString;

  constructor(expected: ByteString) {
    super(expected);
    this.expected = expected;
  }

  public unlock(x: ByteString) {
    assert(reverseBytes(x) === this.expected);
  }
}
`,
    unlocking: pushBytes(REV_X),
    constructorArgs: { expected: REV_EXPECTED },
  },
  {
    name: 'ecMul (256-iteration double-and-add ladder)',
    src: `
import { SmartContract, assert, ecMul, ecPointX } from 'runar-lang';
import type { Point } from 'runar-lang';

class DepthProbe extends SmartContract {
  readonly expected: bigint;

  constructor(expected: bigint) {
    super(expected);
    this.expected = expected;
  }

  public unlock(p: Point, k: bigint) {
    assert(ecPointX(ecMul(p, k)) === this.expected);
  }
}
`,
    unlocking: pushBytes(EC_POINT_HEX) + pushNum(EC_K),
    constructorArgs: { expected: EC_EXPECTED_X },
  },
];

/**
 * Step the whole script, returning the peak of main + alt stack together with
 * how the run ENDED. A peak is only evidence about the code it was measured
 * over: a run that aborts at byte 4 (F-0102: the old 1-byte "Point" push made
 * the ecMul case stop after 7 steps, before the 256-iteration ladder) reports
 * the peak of the preamble, not of the ladder. So the caller must check that
 * the run completed, without error, at the end of the locking script.
 */
interface DepthRun {
  peak: number;
  steps: number;
  isComplete: boolean;
  isSuccess: boolean;
  error: string | undefined;
  context: 'unlocking' | 'locking';
  pc: number;
}

function peakDepth(lockingHex: string, unlockingHex: string): DepthRun {
  const vm = new ScriptVM();
  vm.loadHex(unlockingHex, lockingHex);
  let peak = 0;
  let steps = 0;
  let error: string | undefined;
  for (let i = 0; i < 5_000_000; i++) {
    const step = vm.step();
    if (step === null) break;
    steps++;
    if (step.error !== undefined) error = step.error;
    const depth = vm.currentStack.length + vm.currentAltStack.length;
    if (depth > peak) peak = depth;
  }
  return {
    peak,
    steps,
    isComplete: vm.isComplete,
    isSuccess: vm.isSuccess,
    error,
    context: vm.context,
    pc: vm.pc,
  };
}

/** The run reached the END of the locking script, cleanly and truthy. */
function expectRanToCompletion(name: string, run: DepthRun, lockingHex: string): void {
  const where = `${name}: steps ${run.steps}, ${run.context} pc ${run.pc}, error ${run.error ?? 'none'}`;
  expect(run.error, where).toBeUndefined();
  expect(run.isComplete, where).toBe(true);
  expect(run.context, where).toBe('locking');
  expect(run.pc, where).toBe(lockingHex.length / 2);
  expect(run.isSuccess, where).toBe(true);
}

describe('R-222/R-242: the model bound versus the real stack depth', () => {
  for (const { name, src, unlocking, constructorArgs } of BLIND_SPOTS) {
    it(`${name}: the real peak stays under the engine's element limit`, () => {
      const result = compile(src, { fileName: 'DepthProbe.runar.ts', constructorArgs });
      expect(
        result.success,
        result.diagnostics.map((d) => d.message).join('\n'),
      ).toBe(true);
      const scriptHex = result.scriptHex!;

      const run = peakDepth(scriptHex, unlocking);
      const peak = run.peak;

      // eslint-disable-next-line no-console
      console.log(
        `[R-222] ${name}: real peak ${peak}, model bound ${MODEL_BOUND}, ` +
          `engine limit ${VM_ELEMENT_LIMIT}, script ${scriptHex.length / 2} bytes, ` +
          `${run.steps} steps`,
      );

      // F-0102: the peak below means nothing unless the whole script ran.
      expectRanToCompletion(name, run, scriptHex);

      expect(peak, `${name} exceeded the engine's element limit`).toBeLessThan(
        VM_ELEMENT_LIMIT,
      );
    });
  }

  it('the completion check is not vacuous — a wrong expected value is caught (F-0102)', () => {
    // Same pow probe, satisfied input, but the constructor commits to a wrong
    // result. If expectRanToCompletion could not see a failed final assert,
    // every case above would pass on a failing spend.
    const src = contract('assert(pow(x, 10n) === this.expected);', 'pow');
    const result = compile(src, {
      fileName: 'DepthProbe.runar.ts',
      constructorArgs: { expected: POW_X ** 10n + 1n },
    });
    expect(result.success, result.diagnostics.map((d) => d.message).join('\n')).toBe(true);
    const run = peakDepth(result.scriptHex!, pushNum(POW_X));
    // The run must reach the END and fail only on the final assert: an early
    // abort would also make isSuccess false and prove nothing about the check.
    const where = `steps ${run.steps}, ${run.context} pc ${run.pc}, error ${run.error ?? 'none'}`;
    expect(run.error, where).toBeUndefined();
    expect(run.context, where).toBe('locking');
    expect(run.pc, where).toBe(result.scriptHex!.length / 2);
    expect(run.isSuccess, where).toBe(false);
  });

  it('the measurement is not vacuous — stepping reaches a real depth', () => {
    // A contract with no delegated codegen at all: if even this reports 0, the
    // harness is not stepping and every case above passes for the wrong reason.
    const result = compile(
      contract('assert(x + 1n === this.expected);', 'assert'),
      { fileName: 'DepthProbe.runar.ts' },
    );
    expect(result.success, result.diagnostics.map((d) => d.message).join('\n')).toBe(true);
    expect(peakDepth(result.scriptHex!, '0101' + '0101').peak).toBeGreaterThan(0);
  });
});
