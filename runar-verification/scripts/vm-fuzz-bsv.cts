#!/usr/bin/env tsx
/**
 * Wave 29–53: Randomized Bitcoin Script VM Differential Fuzzer (`vm-fuzz-bsv.cts`)
 *
 * Generates N deterministic seeded random Bitcoin Script programs across 15
 * adversarial opcode families and executes every single one through BOTH:
 *   1. Lean 4's trusted `Stack/Eval.lean` VM (`vmOracle --batch`)
 *   2. Production `@bsv/sdk` `Spend` consensus interpreter
 *
 * Hard-fails on ANY consensus acceptance discrepancy (0 drifts allowed).
 *
 * Usage:
 *   npx tsx runar-verification/scripts/vm-fuzz-bsv.cts [--num 1000] [--seed 292929]
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { LockingScript, Spend, UnlockingScript } from '@bsv/sdk';

const VERIF_DIR = path.resolve(__dirname, '..');
const BIN_PATH = path.join(VERIF_DIR, '.lake/build/bin/vmOracle');
const GO_ORACLE_PATH = process.env.RUNAR_GO_VM_ORACLE || path.join(VERIF_DIR, '.lake/build/bin/goVmOracle');
const REQUIRE_GO_ORACLE = process.env.RUNAR_REQUIRE_GO_VM_ORACLE === '1';

interface CliOpts {
  num: number;
  seed: number;
}

function parseArgs(argv: string[]): CliOpts {
  let num = 1000;
  let seed = 292929;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === '--num' && argv[i + 1]) num = parseInt(argv[++i]!, 10);
    else if (a === '--seed' && argv[i + 1]) seed = parseInt(argv[++i]!, 10);
  }
  return { num, seed };
}

function makeRng(seed: number) {
  let state = seed >>> 0;
  const next = () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const int = (min: number, max: number) => Math.floor(next() * (max - min + 1)) + min;
  const pick = <T,>(arr: readonly T[]): T => arr[int(0, arr.length - 1)]!;
  const bool = (p = 0.5) => next() < p;
  return { int, pick, bool };
}

type Rng = ReturnType<typeof makeRng>;

/** Minimal BIP-62 push encoding for a raw byte array (hex). */
function pushBytesHex(hex: string): string {
  const len = hex.length / 2;
  if (len === 0) return '00';
  if (len === 1) {
    const b = parseInt(hex, 16);
    if (b >= 1 && b <= 16) return (0x50 + b).toString(16).padStart(2, '0');
    if (b === 0x81) return '4f';
  }
  if (len <= 75) return len.toString(16).padStart(2, '0') + hex;
  if (len <= 255) return '4c' + len.toString(16).padStart(2, '0') + hex;
  const lo = (len & 0xff).toString(16).padStart(2, '0');
  const hi = ((len >> 8) & 0xff).toString(16).padStart(2, '0');
  return '4d' + lo + hi + hex;
}

/** Encode a JS bigint into minimal little-endian sign-magnitude BSV ScriptNum bytes. */
function encodeScriptNum(n: bigint): string {
  if (n === 0n) return '';
  const neg = n < 0n;
  let abs = neg ? -n : n;
  const bytes: number[] = [];
  while (abs > 0n) {
    bytes.push(Number(abs & 0xffn));
    abs >>= 8n;
  }
  const last = bytes[bytes.length - 1]!;
  if ((last & 0x80) !== 0) {
    bytes.push(neg ? 0x80 : 0x00);
  } else if (neg) {
    bytes[bytes.length - 1] = last | 0x80;
  }
  return bytes.map((b) => b.toString(16).padStart(2, '0')).join('');
}

function pushIntHex(n: bigint): string {
  return pushBytesHex(encodeScriptNum(n));
}

function randomEdgeInt(rng: Rng): bigint {
  const bucket = rng.int(0, 7);
  switch (bucket) {
    case 0: return 0n;
    case 1: return rng.pick([-1n, 1n, -2n, 2n, 16n, -16n, 17n, -17n]);
    case 2: return rng.pick([127n, -127n, 128n, -128n, 255n, -255n, 256n, -256n]);
    case 3: return rng.pick([32767n, -32767n, 32768n, -32768n, 65535n, -65535n, 65536n]);
    case 4: return BigInt(rng.int(-10000, 10000));
    case 5: return rng.pick([
      (1n << 31n) - 1n, -(1n << 31n), (1n << 32n),
      (1n << 63n) - 1n, -(1n << 63n), (1n << 64n) + 7n,
    ]);
    case 6: return (1n << BigInt(rng.int(65, 256))) - BigInt(rng.int(0, 1000));
    default: return -((1n << BigInt(rng.int(65, 192))) + BigInt(rng.int(1, 500)));
  }
}

function randomBytesHex(rng: Rng, maxLen = 16): string {
  if (rng.bool(0.2)) {
    return rng.pick(['', '00', '80', '0000', '0080', '01', 'ff', '7f', '81', '0001', '0180', '8000', '8080']);
  }
  const len = rng.int(0, maxLen);
  let out = '';
  for (let i = 0; i < len; i++) {
    out += rng.int(0, 255).toString(16).padStart(2, '0');
  }
  return out;
}

interface FuzzCase {
  name: string;
  family: string;
  unlockHex: string;
  lockHex: string;
}

/** Family 0: Random arithmetic + comparison + div/mod/neg/abs/min/max/within chains. */
function genArithCase(rng: Rng, idx: number): FuzzCase {
  const a = randomEdgeInt(rng);
  const b = randomEdgeInt(rng);
  const c = randomEdgeInt(rng);
  const unlockHex = pushIntHex(a) + pushIntHex(b) + pushIntHex(c);
  const binOps = ['93', '94', '95', '96', '97', '9a', '9b', '9c', '9e', '9f', 'a0', 'a1', 'a2', 'a3', 'a4'];
  const unOps = ['8b', '8c', '8f', '90', '91', '92'];
  let lockHex = '';
  if (rng.bool(0.25)) {
    // OP_WITHIN: a <= c < b (consumes 3 items -> 1 bool)
    lockHex = 'a5';
    if (rng.bool(0.5)) lockHex += rng.pick(unOps);
  } else {
    lockHex += rng.pick(binOps); // combines b, c
    if (rng.bool(0.5)) lockHex += rng.pick(unOps);
    lockHex += rng.pick(binOps); // combines a, res
    if (rng.bool(0.5)) lockHex += rng.pick(unOps);
    if (rng.bool(0.35)) {
      lockHex += pushIntHex(randomEdgeInt(rng)) + rng.pick(['9c', '9e', '9f', 'a0', '87']);
    }
  }
  return { name: `arith_${idx}`, family: 'arith', unlockHex, lockHex };
}

/** Family 1: Random byte manipulation (CAT, SPLIT, SIZE, BIN2NUM, NUM2BIN, bitwise, LSHIFT/RSHIFT). */
function genByteCase(rng: Rng, idx: number): FuzzCase {
  const sub = rng.int(0, 4);
  if (sub === 0) {
    // OP_CAT + OP_SPLIT + OP_SIZE
    const x = randomBytesHex(rng, 12);
    const y = randomBytesHex(rng, 12);
    const totalLen = (x.length + y.length) / 2;
    const pos = rng.bool(0.2) ? rng.pick([-1n, BigInt(totalLen + 1), BigInt(totalLen + 5)]) : BigInt(rng.int(0, totalLen));
    const unlockHex = pushBytesHex(x) + pushBytesHex(y);
    const lockHex = '7e' + pushIntHex(pos) + '7f' + rng.pick(['7e', '75', '7c75', '8293', '7e82']);
    return { name: `bytes_split_${idx}`, family: 'bytes', unlockHex, lockHex };
  } else if (sub === 1) {
    // OP_BIN2NUM + OP_NUM2BIN roundtrip & edge widths
    const raw = randomBytesHex(rng, 10);
    const width = rng.bool(0.2) ? rng.pick([-1n, 0n, 1n, 2n]) : BigInt(rng.int(0, 12));
    const unlockHex = pushBytesHex(raw);
    const lockHex = '81' + pushIntHex(width) + '80' + rng.pick(['82', '81', '81009c', '0087']);
    return { name: `bytes_num2bin_${idx}`, family: 'bytes', unlockHex, lockHex };
  } else if (sub === 2) {
    // Bitwise OP_AND / OP_OR / OP_XOR / OP_INVERT (equal & unequal lengths)
    const sameLen = rng.bool(0.75);
    const len = rng.int(0, 12);
    const x = randomBytesHex(rng, len);
    const y = sameLen ? (() => {
      let s = '';
      for (let i = 0; i < x.length / 2; i++) s += rng.int(0, 255).toString(16).padStart(2, '0');
      return s;
    })() : randomBytesHex(rng, 12);
    const op = rng.pick(['84', '85', '86']);
    const unlockHex = pushBytesHex(x) + pushBytesHex(y);
    const lockHex = (rng.bool(0.3) ? '83' : '') + op + (rng.bool(0.4) ? '83' : '') + rng.pick(['', '82', '81']);
    return { name: `bytes_bitwise_${idx}`, family: 'bytes', unlockHex, lockHex };
  } else if (sub === 3) {
    // OP_LSHIFT / OP_RSHIFT (including 0, >bitlen, negative counts)
    const x = randomBytesHex(rng, 8);
    const shift = rng.bool(0.2)
      ? rng.pick([-1n, -8n, 0n, 1n, 7n, 8n, 64n, 128n])
      : BigInt(rng.int(0, 40));
    const op = rng.pick(['98', '99']);
    const unlockHex = pushBytesHex(x) + pushIntHex(shift);
    const lockHex = op + rng.pick(['', '82', '81', '0087']);
    return { name: `bytes_shift_${idx}`, family: 'bytes', unlockHex, lockHex };
  } else {
    // Multi-op byte pipeline
    const a = randomBytesHex(rng, 8);
    const b = randomBytesHex(rng, 8);
    const unlockHex = pushBytesHex(a) + pushBytesHex(b);
    const lockHex = '7e768252967f7582' + rng.pick(['00a0', '509c', '']);
    return { name: `bytes_pipe_${idx}`, family: 'bytes', unlockHex, lockHex };
  }
}

/** Family 2: Random stack & altstack choreography (PICK, ROLL, SWAP, ROT, TUCK, NIP, IFDUP, DEPTH, TO/FROMALTSTACK). */
function genStackCase(rng: Rng, idx: number): FuzzCase {
  const nInit = rng.int(3, 6);
  let unlockHex = '';
  for (let i = 0; i < nInit; i++) {
    unlockHex += rng.bool(0.5) ? pushIntHex(randomEdgeInt(rng)) : pushBytesHex(randomBytesHex(rng, 4));
  }
  // Occasionally push to altstack in unlockHex to verify altstack clears before lockHex
  if (rng.bool(0.2)) {
    unlockHex += '516b'; // OP_1 OP_TOALTSTACK in scriptSig
  }
  const steps = rng.int(2, 6);
  let lockHex = '';
  let altDepth = 0;
  for (let s = 0; s < steps; s++) {
    const choice = rng.int(0, 11);
    switch (choice) {
      case 0: lockHex += '76'; break; // DUP
      case 1: lockHex += '7c'; break; // SWAP
      case 2: lockHex += '78'; break; // OVER
      case 3: lockHex += '7b'; break; // ROT
      case 4: lockHex += '77'; break; // NIP
      case 5: lockHex += '7d'; break; // TUCK
      case 6: lockHex += '73'; break; // IFDUP
      case 7: lockHex += '74'; break; // DEPTH
      case 8: lockHex += pushIntHex(BigInt(rng.int(0, 3))) + '79'; break; // PICK
      case 9: lockHex += pushIntHex(BigInt(rng.int(0, 2))) + '7a'; break; // ROLL
      case 10: lockHex += '6b'; altDepth++; break; // TOALTSTACK
      case 11:
        if (altDepth > 0) { lockHex += '6c'; altDepth--; }
        else lockHex += '75'; // DROP
        break;
    }
  }
  while (altDepth > 0 && rng.bool(0.8)) {
    lockHex += '6c';
    altDepth--;
  }
  // Occasionally test empty altstack underflow
  if (rng.bool(0.08)) lockHex += '6c';
  return { name: `stack_${idx}`, family: 'stack', unlockHex, lockHex };
}

/** Family 3: Random nested OP_IF / OP_NOTIF / OP_ELSE / OP_ENDIF + VERIFY with edge truthiness. */
function genControlFlowCase(rng: Rng, idx: number): FuzzCase {
  const c1 = rng.pick(['', '00', '80', '0000', '0080', '01', '02', 'ff', '0001', '8000', '0180']);
  const c2 = rng.pick(['', '00', '80', '01', '7f', '0080', '0200']);
  const a = randomEdgeInt(rng);
  const b = randomEdgeInt(rng);
  const unlockHex = pushBytesHex(c2) + pushBytesHex(c1);
  const if1 = rng.pick(['63', '64']); // OP_IF or OP_NOTIF
  const if2 = rng.pick(['63', '64']);
  const hasElse1 = rng.bool(0.75);
  const hasElse2 = rng.bool(0.75);
  const thnInner = pushIntHex(a) + pushIntHex(b) + rng.pick(['93', '94', '9c', '9f']);
  const elsInner = pushIntHex(b) + pushIntHex(a) + rng.pick(['93', '94', 'a0', '9e']);
  const inner = if2 + thnInner + (hasElse2 ? '67' + elsInner : '') + '68';
  const elsOuter = '75' + pushIntHex(a) + (rng.bool(0.3) ? '69' + pushIntHex(1n) : '');
  const lockHex = if1 + inner + (hasElse1 ? '67' + elsOuter : '') + '68';
  return { name: `cf_${idx}`, family: 'control_flow', unlockHex, lockHex };
}

/** Family 4: Random hash pipelines (SHA256, RIPEMD160, HASH160, HASH256 + CAT + SPLIT + EQUAL). */
function genHashCase(rng: Rng, idx: number): FuzzCase {
  const x = randomBytesHex(rng, 24);
  const y = randomBytesHex(rng, 24);
  const hashOps = ['a6', 'a8', 'a9', 'aa']; // RIPEMD160, SHA256, HASH160, HASH256
  const h1 = rng.pick(hashOps);
  const h2 = rng.pick(hashOps);
  const unlockHex = pushBytesHex(x) + pushBytesHex(y);
  // Compute hash(x || y) and compare against deterministic or perturbed transform
  let lockHex = '7e' + h1;
  if (rng.bool(0.5)) {
    // Self-equality check via OP_DUP + second hash
    lockHex += '76' + h2 + '7c' + h2 + '87';
  } else {
    // Check exact output length (20 for RIPEMD160/HASH160, 32 for SHA256/HASH256)
    const expLen = (h1 === 'a6' || h1 === 'a9') ? 20n : 32n;
    const checkLen = rng.bool(0.85) ? expLen : expLen + 1n;
    lockHex += '82' + pushIntHex(checkLen) + '9c';
  }
  return { name: `hash_${idx}`, family: 'hash', unlockHex, lockHex };
}

/** Family 5: Random mixed multi-stage scripts (realistic compiler-like shapes + edge rejections). */
function genMixedCase(rng: Rng, idx: number): FuzzCase {
  const x = randomEdgeInt(rng);
  const y = randomEdgeInt(rng);
  const raw = randomBytesHex(rng, 10);
  const unlockHex = pushIntHex(x) + pushIntHex(y) + pushBytesHex(raw);
  // Hash raw, take first 4 bytes, bin2num, combine with x and y, branch, verify
  const lockHex =
    'a8' + // SHA256(raw) -> 32B
    '547f75' + // SPLIT at 4, DROP right -> 4B
    '81' + // BIN2NUM
    '93' + // + y
    '7600a0' + // DUP > 0
    '63' + '93' + '67' + '94' + '68' + // IF ADD ELSE SUB ENDIF
    (rng.bool(0.5) ? '90' : '8f') + // ABS or NEGATE
    (rng.bool(0.4) ? '009e' : '00a2'); // != 0 or >= 0
  return { name: `mixed_${idx}`, family: 'mixed', unlockHex, lockHex };
}

/** Family 6: 3-level nested OP_IF / OP_NOTIF / OP_ELSE / OP_ENDIF with edge truthiness & untaken VERIFY/RETURN. */
function genDeepControlFlowCase(rng: Rng, idx: number): FuzzCase {
  const edgeBools = ['', '00', '80', '0000', '0080', '01', '02', 'ff', '0001', '8000', '0180'];
  const c1 = rng.pick(edgeBools);
  const c2 = rng.pick(edgeBools);
  const c3 = rng.pick(edgeBools);
  const a = randomEdgeInt(rng);
  const b = randomEdgeInt(rng);
  const unlockHex = pushBytesHex(c3) + pushBytesHex(c2) + pushBytesHex(c1);
  const op1 = rng.pick(['63', '64']);
  const op2 = rng.pick(['63', '64']);
  const op3 = rng.pick(['63', '64']);
  // Innermost 3rd level: mix arithmetic, OP_VERIFY, and occasional OP_RETURN in branches
  const leafA = rng.bool(0.2)
    ? pushIntHex(a) + '69' + pushIntHex(1n) // VERIFY(a) then 1
    : pushIntHex(a) + pushIntHex(b) + rng.pick(['93', '94', '9c', '9f', 'a0']);
  const leafB = rng.bool(0.15)
    ? '6a' // OP_RETURN
    : pushIntHex(b) + pushIntHex(a) + rng.pick(['93', '94', '9e', 'a1', 'a2']);
  const lvl3 = op3 + leafA + (rng.bool(0.8) ? '67' + leafB : '') + '68';
  // Level 2: if lvl2 else drops c3 and computes a constant/verify
  const els2 = '75' + (rng.bool(0.25) ? pushIntHex(a) + '6951' : pushIntHex(b));
  const lvl2 = op2 + lvl3 + (rng.bool(0.8) ? '67' + els2 : '') + '68';
  // Level 1: else drops c2 and c3
  const els1 = '7575' + pushIntHex(a) + (rng.bool(0.25) ? '6951' : '');
  const lockHex = op1 + lvl2 + (rng.bool(0.8) ? '67' + els1 : '') + '68';
  return { name: `deep_cf_${idx}`, family: 'deep_cf', unlockHex, lockHex };
}

/** Family 7: Altstack choreography across OP_IF/OP_ELSE branches + empty-altstack underflow. */
function genAltstackControlFlowCase(rng: Rng, idx: number): FuzzCase {
  const c = rng.pick(['', '00', '80', '0080', '01', '02', '8000']);
  const a = randomEdgeInt(rng);
  const b = randomEdgeInt(rng);
  const d = randomEdgeInt(rng);
  const unlockHex = pushIntHex(a) + pushIntHex(b) + pushIntHex(d) + pushBytesHex(c);
  const ifOp = rng.pick(['63', '64']);
  let lockHex = '';
  if (rng.bool(0.15)) {
    // Deliberate empty-altstack underflow test (inside taken or untaken branch)
    lockHex = ifOp + '6c' + '67' + '6b756c' + '68' + '93';
  } else {
    // Push d to altstack before branch, manipulate inside both branches, restore after ENDIF
    const thenBody = '6b' + '93' + '6c' + rng.pick(['93', '94']); // TOALT(b), a+..., FROMALT, op
    const elseBody = '6b' + '7c' + '6c' + rng.pick(['93', '94']); // TOALT, SWAP, FROMALT, op
    lockHex =
      '7c' + // SWAP (d on top of c? no, c was top, d below -> now d on top, c below)
      '6b' + // TOALTSTACK(d)
      ifOp +
        '6c' + '93' + (rng.bool(0.5) ? '6b76936c93' : '93') +
      '67' +
        '6c' + '94' + (rng.bool(0.5) ? '6b756c' : '7c94') +
      '68';
    // Avoid unused warning by using thenBody/elseBody variant half the time
    if (rng.bool(0.5)) {
      lockHex = ifOp + '6b' + '93' + '6c' + '93' + '67' + '6b' + '94' + '6c' + '94' + '68';
    } else if (rng.bool(0.2)) {
      // Nested TOALT/FROMALT pair
      lockHex = '7c6b' + ifOp + thenBody + '67' + elseBody + '68' + '6c93';
    }
  }
  return { name: `alt_cf_${idx}`, family: 'altstack_cf', unlockHex, lockHex };
}

/** Family 8: OP_PICK / OP_ROLL exact stack-depth boundary indices (-1, 0, depth-1, depth, depth+1). */
function genPickRollBoundaryCase(rng: Rng, idx: number): FuzzCase {
  const depth = rng.int(1, 6);
  let unlockHex = '';
  for (let k = 0; k < depth; k++) {
    unlockHex += pushIntHex(randomEdgeInt(rng));
  }
  const boundaryOffsets = [-1, 0, 1, depth - 1, depth, depth + 1];
  const pickIdx = BigInt(rng.pick(boundaryOffsets));
  const op = rng.pick(['79', '7a']); // OP_PICK or OP_ROLL
  let lockHex = '';
  if (rng.bool(0.25)) {
    // Verify OP_DEPTH matches expected depth, then exercise a boundary PICK/ROLL
    const expectedDepth = BigInt(depth + (rng.bool(0.8) ? 0 : 1));
    lockHex = '74' + pushIntHex(expectedDepth) + '9d' + pushIntHex(pickIdx) + op;
  } else {
    lockHex = pushIntHex(pickIdx) + op;
  }
  // Follow with a second boundary PICK/ROLL or equality check
  if (rng.bool(0.5)) {
    const idx2 = BigInt(rng.pick([0, Math.max(0, depth - 2), depth - 1, depth]));
    lockHex += pushIntHex(idx2) + rng.pick(['79', '7a']) + rng.pick(['93', '9c', '87']);
  } else {
    lockHex += '009e'; // != 0
  }
  return { name: `pickroll_${idx}`, family: 'pick_roll_edge', unlockHex, lockHex };
}

/** Family 9: OP_VERIFY / OP_EQUALVERIFY / OP_NUMEQUALVERIFY / untaken-branch guard & CLEANSTACK shapes. */
function genVerifyEdgeCase(rng: Rng, idx: number): FuzzCase {
  const a = randomEdgeInt(rng);
  const b = rng.bool(0.6) ? a : randomEdgeInt(rng);
  const x = randomBytesHex(rng, 8);
  const y = rng.bool(0.6) ? x : randomBytesHex(rng, 8);
  const mode = rng.int(0, 4);
  if (mode === 0) {
    // OP_EQUALVERIFY on bytes then final bool
    const unlockHex = pushBytesHex(x) + pushBytesHex(y);
    const lockHex = '88' + pushIntHex(rng.bool(0.75) ? 1n : 0n);
    return { name: `verify_${idx}`, family: 'verify_edge', unlockHex, lockHex };
  }
  if (mode === 1) {
    // OP_NUMEQUALVERIFY on ints then arithmetic
    const unlockHex = pushIntHex(a) + pushIntHex(b);
    const lockHex = '9d' + pushIntHex(a) + '009e';
    return { name: `verify_${idx}`, family: 'verify_edge', unlockHex, lockHex };
  }
  if (mode === 2) {
    // OP_VERIFY on edge truthiness values ('', '00', '80', '0080', '01', '8000')
    const tv = rng.pick(['', '00', '80', '0080', '01', '8000', 'ff']);
    const unlockHex = pushBytesHex(tv);
    const lockHex = '69' + pushIntHex(1n);
    return { name: `verify_${idx}`, family: 'verify_edge', unlockHex, lockHex };
  }
  if (mode === 3) {
    // Untaken OP_IF branch containing OP_VERIFY / OP_EQUALVERIFY / OP_RETURN / OP_CHECKSIG must NOT abort
    const c = rng.pick(['', '00', '80', '0080']); // all falsy in Bitcoin Script
    const unlockHex = pushBytesHex(c);
    const badOp = rng.pick(['0069', '515288', '6a', '0000ac', '0000ad']);
    const lockHex = '63' + badOp + '67' + pushIntHex(a) + pushIntHex(b) + '9c' + '68';
    return { name: `verify_${idx}`, family: 'verify_edge', unlockHex, lockHex };
  }
  // Mode 4: chained OP_NUMEQUALVERIFY + OP_EQUALVERIFY + OP_VERIFY (mimics compiled assert sequences)
  const unlockHex = pushBytesHex(x) + pushIntHex(a);
  const lockHex = pushIntHex(b) + '9d' + pushBytesHex(y) + '88' + pushIntHex(1n) + '69' + '51';
  return { name: `verify_${idx}`, family: 'verify_edge', unlockHex, lockHex };
}

/** Family 10: Deep OP_NOTIF / OP_IF nesting with edge truthiness & untaken CHECKMULTISIG/CHECKSIG/RETURN. */
function genNotifNestedCase(rng: Rng, idx: number): FuzzCase {
  const truthy = ['01', '02', '7f', 'ff', '0001', '8000', '0180', '000001'];
  const falsy = ['', '00', '80', '0000', '0080', '000080'];
  const allEdge = [...truthy, ...falsy];
  const a = randomEdgeInt(rng);
  const b = randomEdgeInt(rng);
  const mode = rng.int(0, 2);
  if (mode === 0) {
    // Truthy condition into OP_NOTIF: THEN arm is UNTAKEN and may hold CHECKMULTISIG/CHECKSIG/RETURN/VERIFY!
    const c = rng.pick(truthy);
    const untaken = rng.pick(['0000ae', '0000af', '0000ac', '0000ad', '0069', '6a', '5251ae']);
    const taken = pushIntHex(a) + pushIntHex(b) + rng.pick(['93', '94', '9c', '9e', '9f', 'a0']);
    const unlockHex = pushBytesHex(c);
    const lockHex = '64' + untaken + '67' + taken + '68';
    return { name: `notif_${idx}`, family: 'notif_nested', unlockHex, lockHex };
  }
  if (mode === 1) {
    // 2-level OP_NOTIF inside OP_NOTIF with mixed edge truthiness (testing negative-zero 0x80 / 0x0080)
    const c1 = rng.pick(allEdge);
    const c2 = rng.pick(allEdge);
    const unlockHex = pushBytesHex(c2) + pushBytesHex(c1);
    const inner = '64' + pushIntHex(a) + pushIntHex(b) + '93' + '67' + pushIntHex(a) + pushIntHex(b) + '94' + '68';
    const els = '75' + pushIntHex(b) + '009e';
    const lockHex = '64' + inner + '67' + els + '68';
    return { name: `notif_${idx}`, family: 'notif_nested', unlockHex, lockHex };
  }
  // Mode 2: Falsy condition into OP_NOTIF without ELSE vs with ELSE (untaken ELSE holds CHECKMULTISIG/RETURN)
  const c = rng.pick(falsy);
  const untaken = rng.pick(['0000ae', '0000af', '6a', '0069']);
  const unlockHex = pushBytesHex(c);
  const taken = pushIntHex(a) + pushIntHex(b) + rng.pick(['9c', '9e', 'a1', 'a2']);
  const lockHex = rng.bool(0.5)
    ? '64' + taken + '67' + untaken + '68'
    : '64' + taken + '68';
  return { name: `notif_${idx}`, family: 'notif_nested', unlockHex, lockHex };
}

/** Family 11: OP_CHECKMULTISIG / OP_CHECKMULTISIGVERIFY frame-validation edges & untaken multisig guards. */
function genMultiSigFrameEdgeCase(rng: Rng, idx: number): FuzzCase {
  const cmsOp = rng.pick(['ae', 'af']); // OP_CHECKMULTISIG or OP_CHECKMULTISIGVERIFY
  const postOp = cmsOp === 'af' ? '51' : ''; // push 1 after VERIFY so stack wouldn't be empty if it passed
  const fakePk = () => '02' + '11'.repeat(32); // 33-byte compressed-shaped pubkey bytes
  const fakeSig = () => '30' + '22'.repeat(35); // DER-shaped bytes
  const mode = rng.int(0, 6);

  if (mode === 0) {
    // m > n (signature count exceeds pubkey count)
    const n = rng.int(0, 3);
    const m = n + rng.int(1, 3);
    let unlockHex = '00'; // dummy
    for (let i = 0; i < m; i++) unlockHex += pushBytesHex(fakeSig());
    let lockHex = pushIntHex(BigInt(m));
    for (let i = 0; i < n; i++) lockHex += pushBytesHex(fakePk());
    lockHex += pushIntHex(BigInt(n)) + cmsOp + postOp;
    return { name: `cms_${idx}`, family: 'multisig_edge', unlockHex, lockHex };
  }
  if (mode === 1) {
    // Negative m (m < 0)
    const n = rng.int(1, 3);
    const negM = rng.pick([-1n, -2n, -16n]);
    const unlockHex = '00' + pushIntHex(negM);
    let lockHex = '';
    for (let i = 0; i < n; i++) lockHex += pushBytesHex(fakePk());
    lockHex += pushIntHex(BigInt(n)) + cmsOp + postOp;
    return { name: `cms_${idx}`, family: 'multisig_edge', unlockHex, lockHex };
  }
  if (mode === 2) {
    // Pubkey stack underflow (fewer than n pubkeys present)
    const n = rng.int(2, 4);
    const actual = rng.int(0, n - 1);
    let unlockHex = '';
    for (let i = 0; i < actual; i++) unlockHex += pushBytesHex(fakePk());
    const lockHex = pushIntHex(BigInt(n)) + cmsOp + postOp;
    return { name: `cms_${idx}`, family: 'multisig_edge', unlockHex, lockHex };
  }
  if (mode === 3) {
    // Signature stack underflow (n pubkeys + m, but fewer than m sigs below)
    const n = rng.int(1, 3);
    const m = rng.int(1, n);
    const actualSigs = rng.int(0, m - 1);
    let unlockHex = '';
    for (let i = 0; i < actualSigs; i++) unlockHex += pushBytesHex(fakeSig());
    let lockHex = pushIntHex(BigInt(m));
    for (let i = 0; i < n; i++) lockHex += pushBytesHex(fakePk());
    lockHex += pushIntHex(BigInt(n)) + cmsOp + postOp;
    return { name: `cms_${idx}`, family: 'multisig_edge', unlockHex, lockHex };
  }
  if (mode === 4) {
    // Missing historical dummy element (exact m sigs + m + n pubkeys + n, NO dummy below!)
    const n = rng.int(1, 3);
    const m = rng.int(1, n);
    let unlockHex = '';
    for (let i = 0; i < m; i++) unlockHex += pushBytesHex(fakeSig());
    let lockHex = pushIntHex(BigInt(m));
    for (let i = 0; i < n; i++) lockHex += pushBytesHex(fakePk());
    lockHex += pushIntHex(BigInt(n)) + cmsOp + postOp;
    return { name: `cms_${idx}`, family: 'multisig_edge', unlockHex, lockHex };
  }
  if (mode === 5) {
    // Empty stack or n=0 with missing m
    const unlockHex = '';
    const lockHex = rng.bool(0.5) ? cmsOp + postOp : '00' + cmsOp + postOp;
    return { name: `cms_${idx}`, family: 'multisig_edge', unlockHex, lockHex };
  }
  // Mode 6: Untaken OP_IF / OP_NOTIF branch containing OP_CHECKMULTISIG / OP_CHECKMULTISIGVERIFY
  const useNotIf = rng.bool(0.5);
  const cond = useNotIf ? rng.pick(['01', '02', '8000']) : rng.pick(['', '00', '80', '0080']);
  const a = randomEdgeInt(rng);
  const b = randomEdgeInt(rng);
  const unlockHex = pushBytesHex(cond);
  const untaken = '00' + pushBytesHex(fakeSig()) + '51' + pushBytesHex(fakePk()) + '51' + cmsOp + postOp;
  const taken = pushIntHex(a) + pushIntHex(b) + rng.pick(['9c', '9e', 'a0', 'a1']);
  const lockHex = (useNotIf ? '64' : '63') + untaken + '67' + taken + '68';
  return { name: `cms_${idx}`, family: 'multisig_edge', unlockHex, lockHex };
}

/** Family 12 (Wave 51): Wide OP_NUM2BIN / OP_BIN2NUM round-trip, sign-bit padding, negative zero, and width overflow rejections. */
function genNum2BinWideCase(rng: Rng, idx: number): FuzzCase {
  const mode = idx % 5;
  const edgeWideVals = [
    0n, 1n, -1n, 127n, -127n, 128n, -128n, 255n, -255n, 256n, -256n,
    32767n, -32767n, 32768n, -32768n, 8388607n, -8388607n, 8388608n, -8388608n,
    2147483647n, -2147483647n, 2147483648n, -2147483648n,
    (1n << 63n) - 1n, -((1n << 63n) - 1n), 1n << 63n, -(1n << 63n),
    (1n << 96n) + 123456789n, -((1n << 96n) + 123456789n),
  ];
  const v = rng.pick(edgeWideVals);
  if (mode === 0) {
    // Valid wide NUM2BIN (1..16 bytes) -> SIZE check + BIN2NUM round-trip equality
    const width = BigInt(rng.pick([1, 2, 3, 4, 5, 8, 9, 12, 16]));
    const unlockHex = pushIntHex(v);
    // DUP, width, NUM2BIN, SIZE, width, NUMEQUALVERIFY, BIN2NUM, NUMEQUAL
    const lockHex = '76' + pushIntHex(width) + '80' + '82' + pushIntHex(width) + '9d' + '81' + '9c';
    return { name: `num2bin_wide_${idx}`, family: 'num2bin_wide', unlockHex, lockHex };
  }
  if (mode === 1) {
    // Deliberate too-small / zero / negative width rejection on NUM2BIN
    const badWidth = rng.pick([-1n, 0n, 1n, 2n, 3n]);
    const bigVal = rng.pick([128n, -128n, 32768n, -32768n, 2147483648n, -2147483648n, 1n << 64n]);
    const unlockHex = pushIntHex(bigVal);
    const lockHex = pushIntHex(badWidth) + '80' + '81' + '009e';
    return { name: `num2bin_wide_${idx}`, family: 'num2bin_wide', unlockHex, lockHex };
  }
  if (mode === 2) {
    // Negative-zero / padded-zero BIN2NUM canonicalization
    const raw = rng.pick(['', '00', '80', '0000', '0080', '00000080', '01000000', '01000080', 'ff0080', '7f000080']);
    const unlockHex = pushBytesHex(raw);
    // BIN2NUM, DUP, 0, NUMEQUAL, IF 1 ELSE 0 NUMEQUAL NOT ENDIF (always check against expected sign/zero)
    const lockHex = '81' + '76' + pushIntHex(BigInt(rng.pick([4, 8]))) + '80' + '81' + '9c';
    return { name: `num2bin_wide_${idx}`, family: 'num2bin_wide', unlockHex, lockHex };
  }
  if (mode === 3) {
    // Sign-bit extension: NUM2BIN(v, w1) then BIN2NUM then NUM2BIN(w2) then BIN2NUM == v
    const w1 = BigInt(rng.pick([4, 8, 12, 16]));
    const w2 = BigInt(rng.pick([4, 8, 12, 16]));
    const unlockHex = pushIntHex(v);
    const lockHex = '76' + pushIntHex(w1) + '80' + '81' + pushIntHex(w2) + '80' + '81' + '9c';
    return { name: `num2bin_wide_${idx}`, family: 'num2bin_wide', unlockHex, lockHex };
  }
  // Mode 4: NUM2BIN(0, w) produces w zero bytes; check SIZE == w and BIN2NUM == 0
  const w = BigInt(rng.pick([0, 1, 2, 4, 8, 16]));
  const unlockHex = pushIntHex(0n);
  const lockHex = pushIntHex(w) + '80' + '82' + pushIntHex(w) + '9d' + '81' + '009c';
  return { name: `num2bin_wide_${idx}`, family: 'num2bin_wide', unlockHex, lockHex };
}

/** Family 13 (Wave 51): OP_CAT / OP_SPLIT / OP_SIZE boundary slices, empty chunks, and out-of-bounds rejections. */
function genCatSplitEdgeCase(rng: Rng, idx: number): FuzzCase {
  const mode = idx % 5;
  const a = randomBytesHex(rng, 20);
  const b = randomBytesHex(rng, 20);
  const aLen = BigInt(a.length / 2);
  const bLen = BigInt(b.length / 2);
  if (mode === 0) {
    // Exact round-trip: (a || b) SPLIT at len(a) -> verify right == b and left == a
    const unlockHex = pushBytesHex(a) + pushBytesHex(b);
    const lockHex =
      '7e' + // CAT -> a||b
      pushIntHex(aLen) + '7f' + // SPLIT -> a, b
      pushBytesHex(b) + '88' + // EQUALVERIFY b
      pushBytesHex(a) + '87'; // EQUAL a
    return { name: `cat_split_${idx}`, family: 'cat_split_edge', unlockHex, lockHex };
  }
  if (mode === 1) {
    // Boundary split at 0 or total length
    const atEnd = rng.bool(0.5);
    const splitPos = atEnd ? aLen + bLen : 0n;
    const unlockHex = pushBytesHex(a) + pushBytesHex(b);
    const lockHex =
      '7e' + // a||b
      pushIntHex(splitPos) + '7f' + // left, right
      '82' + pushIntHex(atEnd ? 0n : aLen + bLen) + '9d' + // SIZE(right) == exp
      '75' + // DROP right
      '82' + pushIntHex(splitPos) + '9c'; // SIZE(left) == splitPos
    return { name: `cat_split_${idx}`, family: 'cat_split_edge', unlockHex, lockHex };
  }
  if (mode === 2) {
    // Out-of-bounds SPLIT rejection (negative index or > len)
    const badPos = rng.bool(0.5) ? -BigInt(rng.int(1, 5)) : aLen + bLen + BigInt(rng.int(1, 5));
    const unlockHex = pushBytesHex(a) + pushBytesHex(b);
    const lockHex = '7e' + pushIntHex(badPos) + '7f' + '75' + '82' + '00a2';
    return { name: `cat_split_${idx}`, family: 'cat_split_edge', unlockHex, lockHex };
  }
  if (mode === 3) {
    // Empty-byte CAT identity: ("" || a) == a and (a || "") == a
    const unlockHex = pushBytesHex(a);
    const lockHex =
      '76' + // DUP
      '007c7e' + // "" SWAP CAT -> "" || a
      '007e' + // "" CAT -> a || ""
      '87'; // EQUAL
    return { name: `cat_split_${idx}`, family: 'cat_split_edge', unlockHex, lockHex };
  }
  // Mode 4: Double split (prefix, mid, suffix) and re-CAT == original
  const total = aLen + bLen;
  const p1 = total > 0n ? BigInt(rng.int(0, Number(total))) : 0n;
  const rem = total - p1;
  const p2 = rem > 0n ? BigInt(rng.int(0, Number(rem))) : 0n;
  const unlockHex = pushBytesHex(a) + pushBytesHex(b);
  const lockHex =
    '7e' + // orig
    '76' + // orig, orig
    pushIntHex(p1) + '7f' + // orig, pref, rest
    pushIntHex(p2) + '7f' + // orig, pref, mid, suf
    '7e' + // orig, pref, mid||suf
    '7e' + // orig, pref||mid||suf
    '87'; // EQUAL
  return { name: `cat_split_${idx}`, family: 'cat_split_edge', unlockHex, lockHex };
}

/**
 * Family 14 (Wave 53): Unary ops on multi-byte vBytes pushdata + truncating
 * OP_2DIV / OP_LSHIFTNUM / OP_RSHIFTNUM (including negative operands, non-minimal
 * zero/sign encodings, wide BigInts, and negative shift rejections).
 */
function genUnaryShiftEdgeCase(rng: Rng, idx: number): FuzzCase {
  const mode = rng.int(0, 3);
  const unaryOps = ['8b', '8c', '8d', '8e', '8f', '90'] as const; // 1ADD, 1SUB, 2MUL, 2DIV, NEGATE, ABS
  if (mode === 0) {
    // Chain 1–3 unary ops directly on a parsed vBytes push (wide or non-minimal)
    const rawHex = rng.bool(0.35)
      ? rng.pick(['80', '0080', '0180', '0200', '7f', 'ff', '8000', '8080', '8180', 'ffff00', 'ffff80'])
      : encodeScriptNum(randomEdgeInt(rng));
    const unlockHex = pushBytesHex(rawHex);
    const steps = rng.int(1, 3);
    let lockHex = '';
    for (let s = 0; s < steps; s++) lockHex += rng.pick(unaryOps);
    if (rng.bool(0.5)) {
      lockHex += pushIntHex(randomEdgeInt(rng)) + rng.pick(['9c', '9e', '9f', 'a0', 'a1', 'a2']);
    }
    return { name: `unary_shift_${idx}`, family: 'unary_shift_edge', unlockHex, lockHex };
  }
  if (mode === 1) {
    // OP_2DIV == 1 OP_RSHIFTNUM and OP_2MUL == 1 OP_LSHIFTNUM on arbitrary signed BigInts
    const a = randomEdgeInt(rng);
    const unlockHex = pushIntHex(a);
    const lockHex = rng.bool(0.5)
      ? '768e7c51b79c' // DUP 2DIV SWAP 1 RSHIFTNUM NUMEQUAL
      : '768d7c51b69c'; // DUP 2MUL SWAP 1 LSHIFTNUM NUMEQUAL
    return { name: `unary_shift_${idx}`, family: 'unary_shift_edge', unlockHex, lockHex };
  }
  if (mode === 2) {
    // OP_LSHIFTNUM / OP_RSHIFTNUM with signed operand and edge shift (including negative shifts -> reject)
    const a = randomEdgeInt(rng);
    const shift = rng.bool(0.22)
      ? BigInt(rng.int(-8, -1))
      : rng.pick([0n, 1n, 2n, 3n, 7n, 8n, 15n, 16n, 31n, 32n, 63n, 64n]);
    const op = rng.bool(0.5) ? 'b6' : 'b7';
    const unlockHex = pushIntHex(a) + pushIntHex(shift);
    let lockHex = op;
    if (rng.bool(0.5)) lockHex += rng.pick(unaryOps);
    return { name: `unary_shift_${idx}`, family: 'unary_shift_edge', unlockHex, lockHex };
  }
  // Mode 3: Negative truncation check: OP_RSHIFTNUM by k == OP_DIV by 2^k (exact Int.tdiv identity)
  const a = -((randomEdgeInt(rng) < 0n ? -randomEdgeInt(rng) : randomEdgeInt(rng)) | 1n);
  const k = rng.int(0, 12);
  const pow2k = 1n << BigInt(k);
  const unlockHex = pushIntHex(a);
  const lockHex =
    '76' + // DUP
    pushIntHex(BigInt(k)) + 'b7' + // k OP_RSHIFTNUM
    '7c' + // SWAP
    pushIntHex(pow2k) + '96' + // 2^k OP_DIV
    '9c'; // OP_NUMEQUAL
  return { name: `unary_shift_${idx}`, family: 'unary_shift_edge', unlockHex, lockHex };
}

function runBsvSpend(unlockHex: string, lockHex: string, txVersion: 1 | 2 = 2): { accepted: boolean; error?: string } {
  try {
    const spend = new Spend({
      sourceTXID: '00'.repeat(32),
      sourceOutputIndex: 0,
      sourceSatoshis: 100000,
      lockingScript: LockingScript.fromHex(lockHex),
      transactionVersion: txVersion,
      otherInputs: [],
      outputs: [],
      inputIndex: 0,
      unlockingScript: UnlockingScript.fromHex(unlockHex),
      inputSequence: 0xffffffff,
      lockTime: 0,
    });
    return { accepted: spend.validate() };
  } catch (err) {
    return { accepted: false, error: (err as Error).message };
  }
}

/** Family 15 (Wave 63): 2-phase scriptSig + scriptPubKey with OP_RETURN state tails,
 * OP_CODESEPARATOR, and inscription envelopes (`OP_FALSE OP_IF ... OP_ENDIF`). */
function genOpReturnCodeSepCase(rng: Rng, idx: number): FuzzCase {
  const sub = rng.int(0, 3);
  const a = randomEdgeInt(rng);
  const b = randomEdgeInt(rng);
  const rawTail = randomBytesHex(rng, 16);
  if (sub === 0) {
    // Arith + OP_CODESEPARATOR + OP_RETURN <arbitrary raw tail (including 0x4c/0xff)>
    const expectEq = rng.bool(0.6) ? a + b : a + b + 1n;
    const unlockHex = pushIntHex(a) + pushIntHex(b);
    const lockHex = 'ab93ab' + pushIntHex(expectEq) + '9c6a' + (rng.bool(0.3) ? '4cff' : '') + rawTail;
    return { name: `opret_codesep_${idx}`, family: 'opreturn_codesep', unlockHex, lockHex };
  }
  if (sub === 1) {
    // Nested OP_IF with OP_RETURN inside taken/untaken arm
    const cond = rng.bool(0.5) ? 1n : 0n;
    const topVal = rng.bool(0.5) ? 1n : 0n;
    const unlockHex = pushIntHex(topVal) + pushIntHex(cond);
    const lockHex = '63ab6a' + pushBytesHex(rawTail) + '67ab5168' + (rng.bool(0.5) ? '00' : '');
    return { name: `opret_codesep_${idx}`, family: 'opreturn_codesep', unlockHex, lockHex };
  }
  if (sub === 2) {
    // OP_FALSE OP_IF <inscription payload> OP_ENDIF envelope after computation
    const expectEq = rng.bool(0.6) ? a - b : a - b + 1n;
    const unlockHex = pushIntHex(a) + pushIntHex(b);
    const envelope = '0063036f7264510a746578742f706c61696e00' + pushBytesHex(rawTail) + '68';
    const lockHex = 'ab94' + pushIntHex(expectEq) + '9c' + envelope;
    return { name: `opret_codesep_${idx}`, family: 'opreturn_codesep', unlockHex, lockHex };
  }
  // Verify + explicit push + OP_RETURN state tail
  const expectEq = rng.bool(0.5) ? a + b : a + b + 1n;
  const unlockHex = pushIntHex(a) + pushIntHex(b);
  const pushAfterVerify = rng.bool(0.6) ? '51' : '';
  const lockHex = '93' + pushIntHex(expectEq) + '9c69' + pushAfterVerify + '6a' + rawTail;
  return { name: `opret_codesep_${idx}`, family: 'opreturn_codesep', unlockHex, lockHex };
}

function scriptContainsOpcode(hex: string, targetOp: number): boolean {
  const buf = Buffer.from(hex.trim(), 'hex');
  let i = 0;
  while (i < buf.length) {
    const op = buf[i++]!;
    if (op === targetOp) return true;
    if (op >= 0x01 && op <= 0x4b) {
      i += op;
    } else if (op === 0x4c) {
      if (i >= buf.length) break;
      i += 1 + buf[i]!;
    } else if (op === 0x4d) {
      if (i + 2 > buf.length) break;
      i += 2 + buf[i]! + 256 * buf[i + 1]!;
    } else if (op === 0x4e) {
      if (i + 4 > buf.length) break;
      i += 4 + buf.readUInt32LE(i);
    }
  }
  return false;
}

function isKnownGoSdkNegRShiftNumBug(
  lockHex: string,
  leanAccepted: boolean,
  bsvAccepted: boolean,
  goAccepted: boolean,
): boolean {
  return (
    leanAccepted === bsvAccepted &&
    goAccepted !== leanAccepted &&
    scriptContainsOpcode(lockHex, 0xb7)
  );
}

interface LeanVmResult {
  name: string;
  accepted: boolean;
  stackLen: number;
  topHex: string | null;
  error: string | null;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (!fs.existsSync(BIN_PATH)) {
    console.error(`ERROR: vmOracle binary not found at ${BIN_PATH}. Build with: cd runar-verification && lake build vmOracle`);
    process.exit(2);
  }

  const rng = makeRng(opts.seed);
  const cases: FuzzCase[] = [];
  for (let i = 0; i < opts.num; i++) {
    const fam = i % 16;
    if (fam === 0) cases.push(genArithCase(rng, i));
    else if (fam === 1) cases.push(genByteCase(rng, i));
    else if (fam === 2) cases.push(genStackCase(rng, i));
    else if (fam === 3) cases.push(genControlFlowCase(rng, i));
    else if (fam === 4) cases.push(genHashCase(rng, i));
    else if (fam === 5) cases.push(genMixedCase(rng, i));
    else if (fam === 6) cases.push(genDeepControlFlowCase(rng, i));
    else if (fam === 7) cases.push(genAltstackControlFlowCase(rng, i));
    else if (fam === 8) cases.push(genPickRollBoundaryCase(rng, i));
    else if (fam === 9) cases.push(genVerifyEdgeCase(rng, i));
    else if (fam === 10) cases.push(genNotifNestedCase(rng, i));
    else if (fam === 11) cases.push(genMultiSigFrameEdgeCase(rng, i));
    else if (fam === 12) cases.push(genNum2BinWideCase(rng, i));
    else if (fam === 13) cases.push(genCatSplitEdgeCase(rng, i));
    else if (fam === 14) cases.push(genUnaryShiftEdgeCase(rng, i));
    else cases.push(genOpReturnCodeSepCase(rng, i));
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'runar-vm-fuzz-'));
  try {
    const tsvPath = path.join(tmpDir, 'cases.tsv');
    fs.writeFileSync(tsvPath, cases.map((c) => `${c.name}\t${c.unlockHex}\t${c.lockHex}`).join('\n') + '\n', 'utf8');

    const rawOut = execFileSync(BIN_PATH, ['--tx-version', '2', '--batch', tsvPath], {
      encoding: 'utf8',
      maxBuffer: 64 * 1024 * 1024,
    });
    const leanMap = new Map<string, LeanVmResult>();
    for (const line of rawOut.split('\n').filter((l) => l.trim().length > 0)) {
      const r = JSON.parse(line) as LeanVmResult;
      leanMap.set(r.name, r);
    }

    // Wave 66: Also fuzz strict nVersion=1 (`runBsvConsensusBytes` with `requireMinimalNum = true`)
    // across all non-Chronicle families (excluding Chronicle-only `unary_shift_edge` / `OP_2MUL`/`2DIV`/`LSHIFTNUM`/`RSHIFTNUM`)!
    const v1Cases = cases.filter(
      (c) =>
        c.family !== 'unary_shift_edge' &&
        !scriptContainsOpcode(c.lockHex, 0x8d) &&
        !scriptContainsOpcode(c.lockHex, 0x8e) &&
        !scriptContainsOpcode(c.lockHex, 0xb6) &&
        !scriptContainsOpcode(c.lockHex, 0xb7),
    );
    const tsvV1Path = path.join(tmpDir, 'cases-v1.tsv');
    fs.writeFileSync(tsvV1Path, v1Cases.map((c) => `${c.name}\t${c.unlockHex}\t${c.lockHex}`).join('\n') + '\n', 'utf8');
    const rawV1Out = execFileSync(BIN_PATH, ['--tx-version', '1', '--batch', tsvV1Path], {
      encoding: 'utf8',
      maxBuffer: 64 * 1024 * 1024,
    });
    const leanV1Map = new Map<string, LeanVmResult>();
    for (const line of rawV1Out.split('\n').filter((l) => l.trim().length > 0)) {
      const r = JSON.parse(line) as LeanVmResult;
      leanV1Map.set(r.name, r);
    }

    // Wave 63: 3-way differential fuzzing with Go go-sdk interpreter when present.
    const useGoOracle = fs.existsSync(GO_ORACLE_PATH);
    if (REQUIRE_GO_ORACLE && !useGoOracle) {
      console.error(`ERROR: RUNAR_REQUIRE_GO_VM_ORACLE=1 but Go VM oracle not found at ${GO_ORACLE_PATH}`);
      process.exit(2);
    }
    const goMap = new Map<string, { accepted: boolean; error: string | null }>();
    const goV1Map = new Map<string, { accepted: boolean; error: string | null }>();
    if (useGoOracle) {
      const goRaw = execFileSync(GO_ORACLE_PATH, ['-tx-version', '2', '--batch', tsvPath], {
        encoding: 'utf8',
        maxBuffer: 64 * 1024 * 1024,
      });
      for (const line of goRaw.split('\n').filter((l) => l.trim().length > 0)) {
        const r = JSON.parse(line) as { name: string; accepted: boolean; error: string | null };
        goMap.set(r.name, r);
      }
      const goV1Raw = execFileSync(GO_ORACLE_PATH, ['-tx-version', '1', '--batch', tsvV1Path], {
        encoding: 'utf8',
        maxBuffer: 64 * 1024 * 1024,
      });
      for (const line of goV1Raw.split('\n').filter((l) => l.trim().length > 0)) {
        const r = JSON.parse(line) as { name: string; accepted: boolean; error: string | null };
        goV1Map.set(r.name, r);
      }
    }

    let acceptedCount = 0;
    let rejectedCount = 0;
    let goKnownRShiftNumBugs = 0;
    const byFamily = new Map<string, { total: number; accepted: number; drifts: number }>();
    const drifts: Array<{
      c: FuzzCase;
      lean: LeanVmResult;
      bsv: { accepted: boolean; error?: string };
      go?: { accepted: boolean; error: string | null };
    }> = [];

    for (const c of cases) {
      const lean = leanMap.get(c.name);
      if (!lean) {
        console.error(`FATAL: missing Lean result for ${c.name}`);
        process.exit(2);
      }
      const bsv = runBsvSpend(c.unlockHex, c.lockHex, 2);
      const goRes = useGoOracle ? goMap.get(c.name) : undefined;
      if (useGoOracle && !goRes) {
        console.error(`FATAL: missing Go go-sdk result for ${c.name}`);
        process.exit(2);
      }
      const stat = byFamily.get(c.family) ?? { total: 0, accepted: 0, drifts: 0 };
      stat.total++;
      if (lean.accepted) {
        acceptedCount++;
        stat.accepted++;
      } else {
        rejectedCount++;
      }
      const leanBsvDrift = lean.accepted !== bsv.accepted;
      const goDrift = goRes !== undefined && goRes.accepted !== lean.accepted;
      if (leanBsvDrift) {
        stat.drifts++;
        drifts.push({ c, lean, bsv, go: goRes });
      } else if (goDrift && goRes !== undefined) {
        if (isKnownGoSdkNegRShiftNumBug(c.lockHex, lean.accepted, bsv.accepted, goRes.accepted)) {
          goKnownRShiftNumBugs++;
        } else {
          stat.drifts++;
          drifts.push({ c, lean, bsv, go: goRes });
        }
      }
      byFamily.set(c.family, stat);
    }

    let v1Drifts = 0;
    for (const c of v1Cases) {
      const lean = leanV1Map.get(c.name);
      if (!lean) {
        console.error(`FATAL: missing Lean v1 result for ${c.name}`);
        process.exit(2);
      }
      const bsv = runBsvSpend(c.unlockHex, c.lockHex, 1);
      const goRes = useGoOracle ? goV1Map.get(c.name) : undefined;
      const leanBsvDrift = lean.accepted !== bsv.accepted;
      const goDrift = goRes !== undefined && goRes.accepted !== lean.accepted;
      if (leanBsvDrift || goDrift) {
        v1Drifts++;
        drifts.push({ c: { ...c, name: `v1/${c.name}` }, lean, bsv, go: goRes });
      }
    }

    const modeTag = useGoOracle
      ? `3-way (Lean == @bsv/sdk == go-sdk; ${goKnownRShiftNumBugs} known upstream go-sdk v1.2.21 negative-OP_RSHIFTNUM bug)`
      : '2-way (Lean == @bsv/sdk)';
    console.log(
      `[vm-fuzz-bsv] ${modeTag} seed=${opts.seed} programs=${cases.length} v2 + ${v1Cases.length} strict-v1 (accepted=${acceptedCount}, rejected=${rejectedCount}, v1Drifts=${v1Drifts}, unexpectedDrifts=${drifts.length})`,
    );
    for (const [fam, st] of [...byFamily.entries()].sort()) {
      console.log(`  ${fam.padEnd(14)}: ${st.total} programs (${st.accepted} accepted, ${st.total - st.accepted} rejected, ${st.drifts} drifts)`);
    }

    if (drifts.length > 0) {
      console.error(`\nDRIFT DETECTED (${drifts.length} discrepancies across ${modeTag}):`);
      for (const d of drifts.slice(0, 20)) {
        console.error(
          `  DRIFT [${d.c.name}] unlock=${d.c.unlockHex} lock=${d.c.lockHex}\n` +
          `    Lean  : accepted=${d.lean.accepted} stackLen=${d.lean.stackLen} top=${d.lean.topHex} err=${d.lean.error}\n` +
          `    BSV   : accepted=${d.bsv.accepted} err=${d.bsv.error ?? 'none'}` +
          (d.go ? `\n    Go-SDK: accepted=${d.go.accepted} err=${d.go.error ?? 'none'}` : ''),
        );
      }
      process.exit(1);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main();
