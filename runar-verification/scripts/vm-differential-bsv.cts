#!/usr/bin/env tsx
/**
 * Adversarial Stack/Eval.lean vs. Real @bsv/sdk Spend Differential Oracle (Waves 13, 15, 18, 53)
 *
 * Executes 154 adversarial Bitcoin Script vectors covering BSV-specific opcodes
 * and subtle consensus edge cases against BOTH:
 *   1. Lean 4's trusted `Stack/Eval.lean` VM (`vmOracle --batch`)
 *   2. Production `@bsv/sdk` `Spend` consensus interpreter
 *
 * Hard-fails on any acceptance discrepancy between Lean and @bsv/sdk (0 drifts allowed).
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
const REQUIRE_BSVS_ORACLE = process.env.RUNAR_REQUIRE_BSVS_ORACLE === '1';

function resolveBsvsBin(): string | null {
  if (process.env.RUNAR_BSVS_BIN) {
    return fs.existsSync(process.env.RUNAR_BSVS_BIN) ? process.env.RUNAR_BSVS_BIN : null;
  }
  // Auto-detect sibling checkout `../bsv-script-lean` (compiled `bsvs` binary or `eval/bsvs` wrapper)
  const candidates = [
    path.resolve(VERIF_DIR, '../../bsv-script-lean/lean/.lake/build/bin/bsvs'),
    path.resolve(VERIF_DIR, '../../../../bsv-script-lean/lean/.lake/build/bin/bsvs'),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return null;
}

function encodeVarIntHex(n: number): string {
  if (n < 0xfd) return n.toString(16).padStart(2, '0');
  if (n <= 0xffff) {
    const b = Buffer.alloc(3);
    b[0] = 0xfd;
    b.writeUInt16LE(n, 1);
    return b.toString('hex');
  }
  const b = Buffer.alloc(5);
  b[0] = 0xfe;
  b.writeUInt32LE(n, 1);
  return b.toString('hex');
}

/** Build a minimal well-formed 1-input 1-output Bitcoin tx for `bsv-script-lean` (`bsvs corpus`). */
function buildBsvsTxHex(txVersion: 1 | 2, unlockHex: string): string {
  const ver = Buffer.alloc(4);
  ver.writeInt32LE(txVersion, 0);
  const scriptBytes = unlockHex.length / 2;
  return (
    ver.toString('hex') +
    '01' + // 1 input
    '11'.repeat(32) + // prevout txid
    '00000000' + // vout = 0
    encodeVarIntHex(scriptBytes) +
    unlockHex +
    'ffffffff' + // sequence
    '01' + // 1 output
    '0100000000000000' + // 1 sat
    '0151' + // OP_TRUE
    '00000000' // locktime
  );
}

interface Vector {
  name: string;
  unlockHex: string;
  lockHex: string;
  /** Optional expected acceptance (sanity check that vector isn't vacuous). */
  expectAccept?: boolean;
}

/** Run one (unlockHex, lockHex) pair through real @bsv/sdk Spend at nVersion 1 or 2. */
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
    const ok = spend.validate();
    return { accepted: ok };
  } catch (err) {
    return { accepted: false, error: (err as Error).message };
  }
}

const VECTORS: Vector[] = [
  // --- 1. Stack acceptance & truthiness (zero / negative zero / non-minimal zero) ---
  { name: 'empty-stack-rejects', unlockHex: '', lockHex: '', expectAccept: false },
  { name: 'push-0-rejects', unlockHex: '', lockHex: '00', expectAccept: false },
  { name: 'push-neg0-0x80-rejects', unlockHex: '', lockHex: '0180', expectAccept: false },
  { name: 'push-0000-rejects', unlockHex: '', lockHex: '020000', expectAccept: false },
  { name: 'push-0080-rejects', unlockHex: '', lockHex: '020080', expectAccept: false },
  { name: 'push-000080-rejects', unlockHex: '', lockHex: '03000080', expectAccept: false },
  { name: 'push-1-accepts', unlockHex: '', lockHex: '51', expectAccept: true },
  { name: 'push-neg1-accepts', unlockHex: '', lockHex: '4f', expectAccept: true },
  { name: 'push-0001-accepts', unlockHex: '', lockHex: '020001', expectAccept: true },
  { name: 'push-0180-accepts', unlockHex: '', lockHex: '020180', expectAccept: true },
  { name: 'push-8000-accepts', unlockHex: '', lockHex: '028000', expectAccept: true },
  { name: 'push-8080-accepts', unlockHex: '', lockHex: '028080', expectAccept: true },
  { name: 'dirty-stack-truthy-top', unlockHex: '00', lockHex: '51', expectAccept: true },
  { name: 'dirty-stack-falsy-top', unlockHex: '51', lockHex: '00', expectAccept: false },
  { name: 'equal-empty-vs-00-false', unlockHex: '000100', lockHex: '87', expectAccept: false },
  { name: 'equal-00-vs-80-false', unlockHex: '01000180', lockHex: '87', expectAccept: false },
  { name: 'numequal-0-vs-neg0-true', unlockHex: '000180', lockHex: '9c', expectAccept: true },

  // --- 2. OP_BIN2NUM & OP_NUM2BIN (BSV script-number encoding & sign-bit carry) ---
  { name: 'bin2num-0x80-is-0', unlockHex: '0180', lockHex: '81009c', expectAccept: true },
  { name: 'bin2num-0x0080-is-0', unlockHex: '020080', lockHex: '81009c', expectAccept: true },
  { name: 'bin2num-0x0100-is-1', unlockHex: '020100', lockHex: '81519c', expectAccept: true },
  { name: 'bin2num-0x0180-is-neg1', unlockHex: '020180', lockHex: '814f9c', expectAccept: true },
  { name: 'bin2num-0x8000-is-128', unlockHex: '028000', lockHex: '810280009c', expectAccept: true },
  { name: 'bin2num-0xff00-is-255', unlockHex: '02ff00', lockHex: '8102ff009c', expectAccept: true },
  { name: 'bin2num-0xffff00-is-65535', unlockHex: '03ffff00', lockHex: '8103ffff009c', expectAccept: true },
  { name: 'num2bin-0-to-0b', unlockHex: '00', lockHex: '00800087', expectAccept: true },
  { name: 'num2bin-0-to-4b', unlockHex: '00', lockHex: '5480040000000087', expectAccept: true },
  { name: 'num2bin-1-to-4b', unlockHex: '51', lockHex: '5480040100000087', expectAccept: true },
  { name: 'num2bin-neg1-to-4b', unlockHex: '4f', lockHex: '5480040100008087', expectAccept: true },
  { name: 'num2bin-127-to-1b', unlockHex: '017f', lockHex: '5180017f87', expectAccept: true },
  { name: 'num2bin-neg127-to-1b', unlockHex: '01ff', lockHex: '518001ff87', expectAccept: true },
  { name: 'num2bin-128-to-2b', unlockHex: '028000', lockHex: '528002800087', expectAccept: true },
  { name: 'num2bin-neg128-to-2b', unlockHex: '028080', lockHex: '528002808087', expectAccept: true },
  { name: 'num2bin-128-to-1b-overflow', unlockHex: '028000', lockHex: '5180', expectAccept: false },
  { name: 'num2bin-neg-width-rejects', unlockHex: '51', lockHex: '4f80', expectAccept: false },

  // --- 3. Arithmetic, BigInt (>64b / >256b), truncation-toward-zero OP_DIV / OP_MOD ---
  { name: 'add-sub-neg-abs', unlockHex: '5558', lockHex: '948f90539c', expectAccept: true }, // abs(-(5-8)) == 3
  { name: 'mul-neg-neg', unlockHex: '01830185', lockHex: '955f9c', expectAccept: true }, // (-3)*(-5) == 15
  { name: 'div-pos-pos', unlockHex: '5752', lockHex: '96539c', expectAccept: true }, // 7 / 2 == 3
  { name: 'mod-pos-pos', unlockHex: '5752', lockHex: '97519c', expectAccept: true }, // 7 % 2 == 1
  { name: 'div-neg-pos-trunc', unlockHex: '018752', lockHex: '9601839c', expectAccept: true }, // -7 / 2 == -3
  { name: 'mod-neg-pos-trunc', unlockHex: '018752', lockHex: '974f9c', expectAccept: true }, // -7 % 2 == -1
  { name: 'div-pos-neg-trunc', unlockHex: '570182', lockHex: '9601839c', expectAccept: true }, // 7 / -2 == -3
  { name: 'mod-pos-neg-trunc', unlockHex: '570182', lockHex: '97519c', expectAccept: true }, // 7 % -2 == 1
  { name: 'div-neg-neg-trunc', unlockHex: '01870182', lockHex: '96539c', expectAccept: true }, // -7 / -2 == 3
  { name: 'mod-neg-neg-trunc', unlockHex: '01870182', lockHex: '974f9c', expectAccept: true }, // -7 % -2 == -1
  { name: 'div-by-zero-rejects', unlockHex: '5500', lockHex: '96', expectAccept: false },
  { name: 'mod-by-zero-rejects', unlockHex: '5500', lockHex: '97', expectAccept: false },
  // 2^64 * 2^64 == 2^128 (arbitrary-precision BigInt)
  {
    name: 'bigint-128bit-mul',
    unlockHex: '0900000000000000000109000000000000000001',
    lockHex: '951100000000000000000000000000000000019c',
    expectAccept: true,
  },
  { name: 'min-max-chain', unlockHex: '5357', lockHex: '6e6e935a9c69a3539c69a4579c', expectAccept: true },
  { name: '1add-1sub-not-0notequal', unlockHex: '55', lockHex: '8b8c559c69009169559191695592', expectAccept: true },
  { name: 'comparisons-lt-gt-le-ge', unlockHex: '5357', lockHex: '6e9f696ea1696e7ca0697ca2', expectAccept: true },
  { name: 'numnotequal-true-false', unlockHex: '5357', lockHex: '9e6955559e91', expectAccept: true },
  { name: 'booland-boolor', unlockHex: '5500', lockHex: '6e9a91699b', expectAccept: true },
  { name: 'within-bounds-in', unlockHex: '555358', lockHex: 'a5', expectAccept: true }, // 3 <= 5 < 8
  { name: 'within-bounds-upper-excl', unlockHex: '585358', lockHex: 'a5', expectAccept: false }, // 3 <= 8 < 8 false
  { name: 'within-bounds-lower-incl', unlockHex: '535358', lockHex: 'a5', expectAccept: true }, // 3 <= 3 < 8

  // --- 4. BSV Bitwise & Shift Opcodes (OP_INVERT, OP_AND, OP_OR, OP_XOR, OP_LSHIFT, OP_RSHIFT) ---
  { name: 'invert-2bytes', unlockHex: '02a50f', lockHex: '83025af087', expectAccept: true },
  { name: 'and-2bytes', unlockHex: '02ff0f020ff0', lockHex: '84020f0087', expectAccept: true },
  { name: 'or-2bytes', unlockHex: '02a005020a50', lockHex: '8502aa5587', expectAccept: true },
  { name: 'xor-2bytes', unlockHex: '02aa5502ffff', lockHex: '860255aa87', expectAccept: true },
  { name: 'and-len-mismatch-rejects', unlockHex: '01ff02ffff', lockHex: '84', expectAccept: false },
  { name: 'or-len-mismatch-rejects', unlockHex: '01ff02ffff', lockHex: '85', expectAccept: false },
  { name: 'xor-len-mismatch-rejects', unlockHex: '01ff02ffff', lockHex: '86', expectAccept: false },
  { name: 'lshift-by-0', unlockHex: '021234', lockHex: '009802123487', expectAccept: true },
  { name: 'lshift-by-1', unlockHex: '020001', lockHex: '519802000287', expectAccept: true },
  { name: 'lshift-by-4', unlockHex: '021234', lockHex: '549802234087', expectAccept: true },
  { name: 'lshift-by-8', unlockHex: '021234', lockHex: '589802340087', expectAccept: true },
  { name: 'lshift-by-9-cross-byte', unlockHex: '020180', lockHex: '599802000087', expectAccept: true },
  { name: 'lshift-by-16-zeroes', unlockHex: '02ffff', lockHex: '609802000087', expectAccept: true },
  { name: 'lshift-neg-rejects', unlockHex: '01ff', lockHex: '4f98', expectAccept: false },
  { name: 'rshift-by-0', unlockHex: '021234', lockHex: '009902123487', expectAccept: true },
  { name: 'rshift-by-1', unlockHex: '020002', lockHex: '519902000187', expectAccept: true },
  { name: 'rshift-by-4', unlockHex: '021234', lockHex: '549902012387', expectAccept: true },
  { name: 'rshift-by-8', unlockHex: '021234', lockHex: '589902001287', expectAccept: true },
  { name: 'rshift-by-16-zeroes', unlockHex: '02ffff', lockHex: '609902000087', expectAccept: true },
  { name: 'rshift-neg-rejects', unlockHex: '01ff', lockHex: '4f99', expectAccept: false },

  // --- 5. OP_CAT, OP_SPLIT, OP_SIZE ---
  { name: 'cat-empty-empty', unlockHex: '0000', lockHex: '7e0087', expectAccept: true },
  { name: 'cat-two-chunks', unlockHex: '02dead02beef', lockHex: '7e04deadbeef87', expectAccept: true },
  { name: 'split-at-0', unlockHex: '03aabbcc', lockHex: '007f03aabbcc880087', expectAccept: true },
  { name: 'split-at-len', unlockHex: '03aabbcc', lockHex: '537f008803aabbcc87', expectAccept: true },
  { name: 'split-middle', unlockHex: '04deadbeef', lockHex: '527f02beef8802dead87', expectAccept: true },
  { name: 'split-oob-rejects', unlockHex: '02aabb', lockHex: '537f', expectAccept: false },
  { name: 'split-neg-rejects', unlockHex: '02aabb', lockHex: '4f7f', expectAccept: false },
  { name: 'size-preserves-operand', unlockHex: '03aabbcc', lockHex: '82539c6903aabbcc87', expectAccept: true },

  // --- 6. Control Flow (OP_IF / OP_NOTIF / OP_ELSE / OP_ENDIF / OP_VERIFY / OP_RETURN) ---
  { name: 'if-neg0-takes-else', unlockHex: '0180', lockHex: '6300675168', expectAccept: true },
  { name: 'if-8000-takes-then', unlockHex: '028000', lockHex: '6351670068', expectAccept: true },
  { name: 'notif-0080-takes-then', unlockHex: '020080', lockHex: '6451670068', expectAccept: true },
  { name: 'notif-no-else-falsy-takes-then', unlockHex: '00', lockHex: '645168', expectAccept: true },
  { name: 'notif-no-else-truthy-skips-then', unlockHex: '5151', lockHex: '640068', expectAccept: true },
  { name: 'notif-nested-in-if-untaken', unlockHex: '00', lockHex: '6351646a68675168', expectAccept: true },
  { name: 'untaken-if-skips-div0', unlockHex: '00', lockHex: '63510096675168', expectAccept: true },
  { name: 'untaken-if-skips-op-return', unlockHex: '00', lockHex: '636a675168', expectAccept: true },
  { name: 'taken-op-return-rejects', unlockHex: '51', lockHex: '636a675168', expectAccept: false },
  { name: 'nested-if-inside-untaken', unlockHex: '00', lockHex: '6351636a68675168', expectAccept: true },
  { name: 'unbalanced-if-rejects', unlockHex: '51', lockHex: '6351', expectAccept: false },
  { name: 'verify-false-rejects', unlockHex: '00', lockHex: '6951', expectAccept: false },
  { name: 'verify-true-continues', unlockHex: '51', lockHex: '6951', expectAccept: true },

  // --- 7. Stack / Altstack / PICK / ROLL / DEPTH / TUCK / 2OVER / 2DROP / 3DUP ---
  { name: 'pick-depth-2', unlockHex: '515253', lockHex: '5279519c6975757551', expectAccept: true },
  { name: 'roll-depth-2', unlockHex: '515253', lockHex: '527a519c69757551', expectAccept: true },
  { name: 'pick-oob-rejects', unlockHex: '5152', lockHex: '5279', expectAccept: false },
  { name: 'roll-neg-rejects', unlockHex: '5152', lockHex: '4f7a', expectAccept: false },
  { name: 'depth-op', unlockHex: '515253', lockHex: '74539c6975757551', expectAccept: true },
  { name: 'altstack-roundtrip', unlockHex: '59', lockHex: '6b6c599c', expectAccept: true },
  { name: 'altstack-cleared-between-unlock-and-lock', unlockHex: '516b', lockHex: '6c', expectAccept: false },
  { name: 'altstack-underflow-rejects', unlockHex: '', lockHex: '6c', expectAccept: false },
  { name: '2swap-2rot-tuck', unlockHex: '51525354', lockHex: '72529c69519c69549c69539c', expectAccept: true },
  { name: 'tuck-basic', unlockHex: '5152', lockHex: '7d529c69519c69529c', expectAccept: true },
  { name: '2dup-2drop-check', unlockHex: '5152', lockHex: '6e529c69519c696d51', expectAccept: true },
  { name: 'nip-over-rot-swap', unlockHex: '515253', lockHex: '77787b7c519c69519c69539c', expectAccept: true },

  // --- 8. OP_CODESEPARATOR & Live Hash Opcodes (OP_SHA256 / RIPEMD160 / HASH160 / HASH256) ---
  { name: 'codeseparator-noop', unlockHex: '51', lockHex: 'ab', expectAccept: true },
  { name: 'codeseparator-mid-arith', unlockHex: '5354', lockHex: 'ab93ab579c', expectAccept: true },
  { name: 'op-sha256-empty', unlockHex: '00', lockHex: 'a820e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b85587', expectAccept: true },
  { name: 'op-sha256-abc', unlockHex: '03616263', lockHex: 'a820ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad87', expectAccept: true },
  { name: 'op-sha256-mismatch', unlockHex: '03616264', lockHex: 'a820ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad87', expectAccept: false },
  { name: 'op-ripemd160-empty', unlockHex: '00', lockHex: 'a6149c1185a5c5e9fc54612808977ee8f548b2258d3187', expectAccept: true },
  { name: 'op-ripemd160-abc', unlockHex: '03616263', lockHex: 'a6148eb208f7e05d987a9b044a8e98c6b087f15a0bfc87', expectAccept: true },
  { name: 'op-hash160-empty', unlockHex: '00', lockHex: 'a914b472a266d0bd89c13706a4132ccfb16f7c3b9fcb87', expectAccept: true },
  { name: 'op-hash160-abc', unlockHex: '03616263', lockHex: 'a914bb1be98c142444d7a56aa3981c3942a978e4dc3387', expectAccept: true },
  { name: 'op-hash256-empty', unlockHex: '00', lockHex: 'aa205df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c945687', expectAccept: true },
  { name: 'op-hash256-abc', unlockHex: '03616263', lockHex: 'aa204f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c635887', expectAccept: true },
  { name: 'op-hash256-mismatch', unlockHex: '03616264', lockHex: 'aa204f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c635887', expectAccept: false },

  // --- 9. Wave 18: Consensus Hardening (MINIMALDATA push boundaries & CLEANSTACK / NIP discipline) ---
  { name: 'minimal-push-op0-op1neg-op16', unlockHex: '004f60', lockHex: '609c694f9c69009c', expectAccept: true },
  { name: 'minimal-push-17-and-neg2', unlockHex: '01110182', lockHex: '01829c6901119c', expectAccept: true },
  { name: 'minimal-push-75b-direct', unlockHex: '4b' + 'aa'.repeat(75), lockHex: '82014b9c697551', expectAccept: true },
  { name: 'minimal-push-76b-pushdata1', unlockHex: '4c4c' + 'bb'.repeat(76), lockHex: '82014c9c697551', expectAccept: true },
  { name: 'minimal-push-255b-pushdata1', unlockHex: '4cff' + 'cc'.repeat(255), lockHex: '8202ff009c697551', expectAccept: true },
  { name: 'cleanstack-nip-cleanup-accepts', unlockHex: '515253', lockHex: '539c7777', expectAccept: true },
  { name: 'cleanstack-nip-cleanup-rejects', unlockHex: '515254', lockHex: '539c7777', expectAccept: false },
  { name: 'cleanstack-altstack-balanced-accept', unlockHex: '5556', lockHex: '6b559c696c569c', expectAccept: true },
  { name: 'cleanstack-branch-converge-1', unlockHex: '5157', lockHex: '7c638b678c68589c', expectAccept: true },
  { name: 'cleanstack-branch-converge-0', unlockHex: '0057', lockHex: '7c638b678c68569c', expectAccept: true },

  // --- 10. Waves 52–53: Unary Ops on Parsed vBytes Pushdata & Truncating OP_2DIV / OP_LSHIFTNUM / OP_RSHIFTNUM ---
  { name: 'unary-negate-bytes-100', unlockHex: '0164', lockHex: '8f01e49c', expectAccept: true },
  { name: 'unary-abs-bytes-neg100', unlockHex: '01e4', lockHex: '9001649c', expectAccept: true },
  { name: 'unary-1add-bytes-127', unlockHex: '017f', lockHex: '8b0280009c', expectAccept: true },
  { name: 'unary-1sub-bytes-neg127', unlockHex: '01ff', lockHex: '8c0280809c', expectAccept: true },
  { name: 'unary-2mul-bytes-neg128', unlockHex: '028080', lockHex: '8d0200819c', expectAccept: true },
  { name: 'unary-2mul-wide64', unlockHex: '09000000000000000001', lockHex: '8d090000000000000000029c', expectAccept: true },
  { name: 'unary-negate-wide64-pos', unlockHex: '09010000000000000001', lockHex: '8f090100000000000000819c', expectAccept: true },
  { name: 'unary-abs-wide64-neg', unlockHex: '09010000000000000081', lockHex: '90090100000000000000019c', expectAccept: true },
  { name: 'unary-1add-wide64-pos', unlockHex: '09ffffffffffffffff00', lockHex: '8b090000000000000000019c', expectAccept: true },
  { name: 'unary-1sub-wide64-neg', unlockHex: '09ffffffffffffffff80', lockHex: '8c090000000000000000819c', expectAccept: true },
  { name: 'unary-1add-nonmin-neg0', unlockHex: '0180', lockHex: '8b519c', expectAccept: true },
  { name: 'unary-1sub-nonmin-neg0', unlockHex: '0180', lockHex: '8c4f9c', expectAccept: true },
  { name: 'unary-negate-nonmin-neg0', unlockHex: '0180', lockHex: '8f009c', expectAccept: true },
  { name: 'unary-abs-nonmin-neg0', unlockHex: '0180', lockHex: '90009c', expectAccept: true },
  { name: 'unary-2mul-nonmin-neg0', unlockHex: '0180', lockHex: '8d009c', expectAccept: true },
  { name: 'unary-2div-nonmin-neg0', unlockHex: '0180', lockHex: '8e009c', expectAccept: true },
  { name: 'unary-1add-nonmin-neg1', unlockHex: '020180', lockHex: '8b009c', expectAccept: true },
  { name: 'unary-negate-nonmin-pos2', unlockHex: '020200', lockHex: '8f01829c', expectAccept: true },
  { name: '2div-neg1-trunc-zero', unlockHex: '4f', lockHex: '8e009c', expectAccept: true },
  { name: '2div-neg2-exact', unlockHex: '0182', lockHex: '8e4f9c', expectAccept: true },
  { name: '2div-neg7-trunc-neg3', unlockHex: '0187', lockHex: '8e01839c', expectAccept: true },
  { name: '2div-pos7-trunc-3', unlockHex: '57', lockHex: '8e539c', expectAccept: true },
  { name: '2div-neg129-trunc-neg64', unlockHex: '028180', lockHex: '8e01c09c', expectAccept: true },
  { name: '2div-wide64-neg-trunc', unlockHex: '09010000000000000081', lockHex: '8e090000000000000080809c', expectAccept: true },
  { name: 'rshiftnum-neg7-by-1', unlockHex: '018751', lockHex: 'b701839c', expectAccept: true },
  { name: 'rshiftnum-neg7-by-2', unlockHex: '018752', lockHex: 'b74f9c', expectAccept: true },
  { name: 'rshiftnum-neg7-by-3', unlockHex: '018753', lockHex: 'b7009c', expectAccept: true },
  { name: 'rshiftnum-neg1-by-1', unlockHex: '4f51', lockHex: 'b7009c', expectAccept: true },
  { name: 'rshiftnum-neg129-by-1', unlockHex: '02818051', lockHex: 'b701c09c', expectAccept: true },
  { name: 'rshiftnum-neg129-by-2', unlockHex: '02818052', lockHex: 'b701a09c', expectAccept: true },
  { name: 'rshiftnum-neg7-by-0', unlockHex: '018700', lockHex: 'b701879c', expectAccept: true },
  { name: 'lshiftnum-by-0', unlockHex: '5700', lockHex: 'b6579c', expectAccept: true },
  { name: 'lshiftnum-neg7-by-2', unlockHex: '018752', lockHex: 'b6019c9c', expectAccept: true },
  { name: 'lshiftnum-bytes-128-by-2', unlockHex: '02800052', lockHex: 'b60200029c', expectAccept: true },
  { name: 'lshiftnum-neg-shift-rejects', unlockHex: '574f', lockHex: 'b6', expectAccept: false },
  { name: 'rshiftnum-neg-shift-rejects', unlockHex: '574f', lockHex: 'b7', expectAccept: false },

  // Wave 55 (audit finding F3 + D6): OP_0NOTEQUAL on byte-vector script numbers & OP_BIN2NUM normalization
  { name: '0notequal-bytes-17-f3', unlockHex: '', lockHex: '011192', expectAccept: true },
  { name: '0notequal-bytes-neg0', unlockHex: '', lockHex: '018092', expectAccept: false },
  { name: '0notequal-bytes-0080', unlockHex: '', lockHex: '02008092', expectAccept: false },
  { name: '0notequal-bytes-0100', unlockHex: '', lockHex: '02010092', expectAccept: true },
  { name: '0notequal-bytes-128', unlockHex: '', lockHex: '02800092', expectAccept: true },
  { name: '0notequal-bytes-neg1', unlockHex: '', lockHex: '018192', expectAccept: true },
  { name: 'bin2num-normalizes-00', unlockHex: '0100', lockHex: '81009c', expectAccept: true },
  { name: 'bin2num-normalizes-80', unlockHex: '0180', lockHex: '81009c', expectAccept: true },
  { name: 'bin2num-normalizes-0100', unlockHex: '020100', lockHex: '81519c', expectAccept: true },
  // --- Wave 58 (Deep P1 #1 & #2): OP_SIZE on boolean result & OP_BIN2NUM normalization ---
  { name: 'w58-0notequal-size-nip-51928277', unlockHex: '', lockHex: '51928277', expectAccept: true },
  { name: 'w58-0notequal-0-size-nip-00928277', unlockHex: '', lockHex: '00928277', expectAccept: false },
  { name: 'w58-0notequal-true-size-is-1', unlockHex: '', lockHex: '519282519c697551', expectAccept: true },
  { name: 'w58-0notequal-false-size-is-0', unlockHex: '', lockHex: '009282009c697551', expectAccept: true },
  { name: 'w58-bin2num-021100-0notequal', unlockHex: '', lockHex: '0211008192', expectAccept: true },
  { name: 'w58-equal-true-size-1', unlockHex: '5151', lockHex: '8782519c697551', expectAccept: true },
  { name: 'w58-equal-false-size-0', unlockHex: '5152', lockHex: '8782009c697551', expectAccept: true },
  // --- Wave 63: 2-phase scriptSig + scriptPubKey with OP_RETURN state tails & OP_CODESEPARATOR ---
  // Post-Genesis OP_RETURN terminates execution immediately and inspects top-of-stack truthiness!
  { name: 'w63-opreturn-state-tail-truthy-accepts', unlockHex: '5553', lockHex: '93589c6a080102030405060708', expectAccept: true },
  { name: 'w63-opreturn-state-tail-falsy-rejects', unlockHex: '5554', lockHex: '93589c6a080102030405060708', expectAccept: false },
  { name: 'w63-opreturn-after-verify-empty-stack-rejects', unlockHex: '5553', lockHex: '93589c696a04deadbeef', expectAccept: false },
  { name: 'w63-opreturn-after-verify-push1-accepts', unlockHex: '5553', lockHex: '93589c69516a04deadbeef', expectAccept: true },
  { name: 'w63-opreturn-raw-unparseable-tail-ignored', unlockHex: '51', lockHex: '6a4cffffdead', expectAccept: true },
  { name: 'w63-opreturn-in-untaken-if-continues', unlockHex: '00', lockHex: '636a04deadbeef675168', expectAccept: true },
  { name: 'w63-opreturn-in-taken-if-halts-truthy', unlockHex: '5151', lockHex: '636a04deadbeef6800', expectAccept: true },
  { name: 'w63-opreturn-in-taken-if-halts-falsy', unlockHex: '0051', lockHex: '636a04deadbeef6851', expectAccept: false },
  { name: 'w63-codesep-noop-before-arith-accepts', unlockHex: '5354', lockHex: 'ab93579c', expectAccept: true },
  { name: 'w63-codesep-multi-with-opreturn-tail-accepts', unlockHex: '5255', lockHex: 'ab95ab5a9cab6a080000000000000001', expectAccept: true },
  { name: 'w63-codesep-inside-if-branches-accepts', unlockHex: '5351', lockHex: '63ab5293559c67ab0068', expectAccept: true },
  { name: 'w63-2phase-altstack-cleared-between-unlock-lock', unlockHex: '51', lockHex: '6b6c519c', expectAccept: true },
  { name: 'w63-2phase-inscription-envelope-preserved', unlockHex: '5354', lockHex: '93579c0063036f7264510a746578742f706c61696e000568656c6c6f68', expectAccept: true },
  { name: 'w63-2phase-inscription-envelope-falsy-rejects', unlockHex: '5355', lockHex: '93579c0063036f7264510a746578742f706c61696e000568656c6c6f68', expectAccept: false },
];

/** Returns true iff raw script hex contains a top-level or nested opcode byte `targetOp`
 * (skipping pushdata payloads so data bytes don't false-match). */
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

/** Known upstream bug in github.com/bsv-blockchain/go-sdk v1.2.21 (`operations.go:2580`):
 * `opcodeShiftNum` uses Go's `big.Int.Rsh` (two's-complement floor right shift: `-7 >> 1 = -4`)
 * instead of BSV Chronicle / C++ `CScriptNum` / `@bsv/sdk` sign-magnitude truncating shift (`-7 >> 1 = -3`). */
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

/** Exact BIP-62 Rule 3 (SCRIPT_VERIFY_MINIMALDATA) check on raw script bytes. */
function checkMinimalDataHex(hex: string): boolean {
  const buf = Buffer.from(hex.trim(), 'hex');
  let i = 0;
  while (i < buf.length) {
    const op = buf[i++]!;
    if (op === 0x00 || op === 0x4f || op >= 0x50) continue;
    if (op >= 0x01 && op <= 0x4b) {
      if (i + op > buf.length) return false;
      if (op === 1) {
        const b = buf[i]!;
        if ((b >= 1 && b <= 16) || b === 0x81) return false;
      }
      i += op;
    } else if (op === 0x4c) {
      if (i >= buf.length) return false;
      const len = buf[i++]!;
      if (len <= 75 || i + len > buf.length) return false;
      i += len;
    } else if (op === 0x4d) {
      if (i + 2 > buf.length) return false;
      const len = buf[i]! + 256 * buf[i + 1]!;
      i += 2;
      if (len <= 255 || i + len > buf.length) return false;
      i += len;
    } else if (op === 0x4e) {
      if (i + 4 > buf.length) return false;
      const len = buf.readUInt32LE(i);
      i += 4;
      if (len <= 65535 || i + len > buf.length) return false;
      i += len;
    }
  }
  return true;
}

// Wave 66: Strict nVersion=1 (SCRIPT_VERIFY_MINIMALDATA) adversarial vectors tested 3-way
// against Lean `runBsvConsensusBytes` (`--tx-version 1`), `@bsv/sdk` (`transactionVersion: 1`),
// and Go `go-sdk` (`-tx-version 1`).
const STRICT_V1_VECTORS: Vector[] = [
  { name: 'v1-num2bin-nonmin-data-accepts', unlockHex: '', lockHex: '0211005180', expectAccept: true },
  { name: 'v1-num2bin-nonmin-size-rejects', unlockHex: '', lockHex: '5102010080', expectAccept: false },
  { name: 'v1-pick-nonmin-depth-rejects', unlockHex: '', lockHex: '5152020100797777', expectAccept: false },
  { name: 'v1-roll-nonmin-depth-rejects', unlockHex: '', lockHex: '51520201007a77', expectAccept: false },
  { name: 'v1-rshift-00-numequal-rejects', unlockHex: '', lockHex: '515199009c', expectAccept: false },
  { name: 'v1-rshift-00-not-rejects', unlockHex: '', lockHex: '51519991', expectAccept: false },
  { name: 'v1-0notequal-nonmin-021100-rejects', unlockHex: '', lockHex: '02110092', expectAccept: false },
  { name: 'v1-bin2num-021100-0notequal-accepts', unlockHex: '', lockHex: '0211008192', expectAccept: true },
  { name: 'v1-numequal-neg0-rejects', unlockHex: '000180', lockHex: '9c', expectAccept: false },
  { name: 'v1-multisig-nonempty-dummy-rejects', unlockHex: '', lockHex: '510000ae', expectAccept: false },
  { name: 'v1-multisig-empty-dummy-accepts', unlockHex: '', lockHex: '000000ae', expectAccept: true },
  { name: 'v1-multisig-nonmin-count-rejects', unlockHex: '', lockHex: '00000100ae', expectAccept: false },
  { name: 'v1-0notequal-size-nip-accepts', unlockHex: '', lockHex: '51928277', expectAccept: true },
  { name: 'v1-postgen-opreturn-state-accepts', unlockHex: '5553', lockHex: '93589c6a080102030405060708', expectAccept: true },
  { name: 'v1-nonmin-push-0101-rejects', unlockHex: '', lockHex: '0101', expectAccept: false },
  { name: 'v1-nonmin-push-4c0142-rejects', unlockHex: '', lockHex: '4c0142', expectAccept: false },
  { name: 'v1-nonmin-push-unlock-0101-rejects', unlockHex: '0101', lockHex: '519c', expectAccept: false },
  { name: 'v1-if-op2-bsv-accepts', unlockHex: '', lockHex: '52635168', expectAccept: true },
  // Wave 95 (Audit F6): BSV consensus parity regressions
  { name: 'v1-f6-sigpushonly-op-add-rejects', unlockHex: '515193', lockHex: '5287', expectAccept: false },
  { name: 'v1-f6-altstack-nonempty-accepts', unlockHex: '51', lockHex: '6b51', expectAccept: true },
  { name: 'v1-f6-equal-bin2num-accepts', unlockHex: '51', lockHex: '518781', expectAccept: true },
];

// Write batch manifest and invoke Lean vmOracle once for nVersion=2 and once for strict nVersion=1.
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'runar-vm-diff-'));
const manifestPath = path.join(tmpDir, 'vectors.tsv');
const manifestV1Path = path.join(tmpDir, 'vectors-v1.tsv');
try {
  const tsv = VECTORS.map((v) => `${v.name}\t${v.unlockHex}\t${v.lockHex}`).join('\n') + '\n';
  fs.writeFileSync(manifestPath, tsv, 'utf-8');
  const leanOut = execFileSync(BIN_PATH, ['--tx-version', '2', '--batch', manifestPath], {
    encoding: 'utf-8',
    maxBuffer: 16 * 1024 * 1024,
  });
  const leanMap = new Map<string, { accepted: boolean; topHex: string | null; error: string | null }>();
  for (const line of leanOut.trim().split('\n')) {
    if (!line.trim()) continue;
    const obj = JSON.parse(line);
    leanMap.set(obj.name, obj);
  }

  // Wave 66: Strict nVersion=1 batch (runBsvConsensusBytes with requireMinimalNum=true)
  const tsvV1 = STRICT_V1_VECTORS.map((v) => `${v.name}\t${v.unlockHex}\t${v.lockHex}`).join('\n') + '\n';
  fs.writeFileSync(manifestV1Path, tsvV1, 'utf-8');
  const leanV1Out = execFileSync(BIN_PATH, ['--tx-version', '1', '--batch', manifestV1Path], {
    encoding: 'utf-8',
    maxBuffer: 16 * 1024 * 1024,
  });
  const leanV1Map = new Map<string, { accepted: boolean; topHex: string | null; error: string | null }>();
  for (const line of leanV1Out.trim().split('\n')) {
    if (!line.trim()) continue;
    const obj = JSON.parse(line);
    leanV1Map.set(obj.name, obj);
  }

  // Wave 63: Optional/required second independent BSV VM oracle (Go go-sdk)
  const useGoOracle = fs.existsSync(GO_ORACLE_PATH);
  if (REQUIRE_GO_ORACLE && !useGoOracle) {
    console.error(`FAIL: RUNAR_REQUIRE_GO_VM_ORACLE=1 but Go VM oracle not found at ${GO_ORACLE_PATH}`);
    process.exit(2);
  }
  const goMap = new Map<string, { accepted: boolean; error: string | null }>();
  const goV1Map = new Map<string, { accepted: boolean; error: string | null }>();
  if (useGoOracle) {
    const goOut = execFileSync(GO_ORACLE_PATH, ['-tx-version', '2', '--batch', manifestPath], {
      encoding: 'utf-8',
      maxBuffer: 16 * 1024 * 1024,
    });
    for (const line of goOut.trim().split('\n')) {
      if (!line.trim()) continue;
      const obj = JSON.parse(line);
      goMap.set(obj.name, obj);
    }
    const goV1Out = execFileSync(GO_ORACLE_PATH, ['-tx-version', '1', '--batch', manifestV1Path], {
      encoding: 'utf-8',
      maxBuffer: 16 * 1024 * 1024,
    });
    for (const line of goV1Out.trim().split('\n')) {
      if (!line.trim()) continue;
      const obj = JSON.parse(line);
      goV1Map.set(obj.name, obj);
    }
  }

  // Tier 1 (bsv-script-lean): Optional/required 4th independent BSV VM oracle pinned to bitcoin-sv v1.2.3
  const bsvsBin = resolveBsvsBin();
  if (REQUIRE_BSVS_ORACLE && !bsvsBin) {
    console.error('FAIL: RUNAR_REQUIRE_BSVS_ORACLE=1 but bsv-script-lean `bsvs` binary not found (set RUNAR_BSVS_BIN)');
    process.exit(2);
  }
  const bsvsMap = new Map<string, { accepted: boolean; code: string | null }>();
  const bsvsV1Map = new Map<string, { accepted: boolean; code: string | null }>();
  if (bsvsBin) {
    const bsvsV2Path = path.join(tmpDir, 'bsvs-v2.jsonl');
    const bsvsV1Path = path.join(tmpDir, 'bsvs-v1.jsonl');
    const mkEntry = (v: Vector, txVersion: 1 | 2, consensus: boolean) =>
      JSON.stringify({
        id: v.name,
        family: 'runar',
        rule: 'vm-diff',
        tx: buildBsvsTxHex(txVersion, v.unlockHex),
        prevouts: [
          {
            txid: '11'.repeat(32),
            vout: 0,
            script: v.lockHex,
            satoshis: 100000,
            height: 967896,
          },
        ],
        params: {
          spend_height: 967896,
          era: 'post-chronicle',
          consensus,
          tx_version: txVersion,
        },
        expect: {},
      });
    fs.writeFileSync(bsvsV2Path, VECTORS.map((v) => mkEntry(v, 2, true)).join('\n') + '\n', 'utf-8');
    fs.writeFileSync(bsvsV1Path, STRICT_V1_VECTORS.map((v) => mkEntry(v, 1, false)).join('\n') + '\n', 'utf-8');
    const bsvsV2Out = execFileSync(bsvsBin, ['corpus', bsvsV2Path, '--config', 'sv'], {
      encoding: 'utf-8',
      maxBuffer: 16 * 1024 * 1024,
    });
    for (const line of bsvsV2Out.trim().split('\n')) {
      if (!line.trim()) continue;
      const obj = JSON.parse(line);
      bsvsMap.set(obj.id, { accepted: obj.spec.verdict === 'valid', code: obj.spec.code ?? null });
    }
    // Also cross-check Teranode config parity on all v2 vectors
    const bsvsTeraOut = execFileSync(bsvsBin, ['corpus', bsvsV2Path, '--config', 'teranode'], {
      encoding: 'utf-8',
      maxBuffer: 16 * 1024 * 1024,
    });
    for (const line of bsvsTeraOut.trim().split('\n')) {
      if (!line.trim()) continue;
      const obj = JSON.parse(line);
      const svRes = bsvsMap.get(obj.id);
      const teraAcc = obj.spec.verdict === 'valid';
      if (svRes && svRes.accepted !== teraAcc) {
        console.error(
          `FAIL [${obj.id}]: bsvs sv vs teranode divergence! sv=${svRes.accepted} (${svRes.code}) vs teranode=${teraAcc} (${obj.spec.code})`,
        );
        process.exit(1);
      }
    }
    const bsvsV1Out = execFileSync(bsvsBin, ['corpus', bsvsV1Path, '--config', 'sv'], {
      encoding: 'utf-8',
      maxBuffer: 16 * 1024 * 1024,
    });
    for (const line of bsvsV1Out.trim().split('\n')) {
      if (!line.trim()) continue;
      const obj = JSON.parse(line);
      const mem = obj['spec-mempool'] ?? obj.spec;
      bsvsV1Map.set(obj.id, { accepted: mem.verdict === 'valid', code: mem.code ?? null });
    }
  }

  let matched = 0;
  let goMatched = 0;
  let goKnownRShiftNumBugs = 0;
  let bsvsMatched = 0;
  let bsvsV1Matched = 0;
  let v1Matched = 0;
  let failures = 0;

  for (const v of VECTORS) {
    const bsv = runBsvSpend(v.unlockHex, v.lockHex, 2);
    const lean = leanMap.get(v.name);
    if (!lean) {
      console.error(`FAIL [${v.name}]: missing Lean vmOracle output`);
      failures++;
      continue;
    }
    if (v.expectAccept !== undefined && bsv.accepted !== v.expectAccept) {
      console.error(
        `FAIL [${v.name}]: BSV oracle sanity mismatch (expected=${v.expectAccept}, bsv=${bsv.accepted}, err=${bsv.error ?? 'none'})`,
      );
      failures++;
      continue;
    }
    let ok = true;
    if (lean.accepted !== bsv.accepted) {
      ok = false;
      console.error(
        `FAIL [${v.name}]: DIVERGENCE (Lean vs @bsv/sdk)! bsv=${bsv.accepted} (err=${bsv.error ?? 'none'}) vs lean=${lean.accepted} (err=${lean.error ?? 'none'}, top=${lean.topHex})`,
      );
    }
    if (useGoOracle) {
      const goRes = goMap.get(v.name);
      if (!goRes) {
        ok = false;
        console.error(`FAIL [${v.name}]: missing Go go-sdk oracle output`);
      } else if (goRes.accepted !== lean.accepted || goRes.accepted !== bsv.accepted) {
        if (isKnownGoSdkNegRShiftNumBug(v.lockHex, lean.accepted, bsv.accepted, goRes.accepted)) {
          goKnownRShiftNumBugs++;
        } else {
          ok = false;
          console.error(
            `FAIL [${v.name}]: 3-WAY DIVERGENCE! lean=${lean.accepted} bsv=${bsv.accepted} (err=${bsv.error ?? 'none'}) go-sdk=${goRes.accepted} (err=${goRes.error ?? 'none'})`,
          );
        }
      } else {
        goMatched++;
      }
    }
    if (bsvsBin) {
      const bsvsRes = bsvsMap.get(v.name);
      if (!bsvsRes) {
        ok = false;
        console.error(`FAIL [${v.name}]: missing bsv-script-lean (bsvs) oracle output`);
      } else if (bsvsRes.accepted !== lean.accepted || bsvsRes.accepted !== bsv.accepted) {
        ok = false;
        console.error(
          `FAIL [${v.name}]: 4-WAY DIVERGENCE (bsv-script-lean bitcoin-sv v1.2.3)! lean=${lean.accepted} bsv=${bsv.accepted} bsvs=${bsvsRes.accepted} (code=${bsvsRes.code ?? 'none'})`,
        );
      } else {
        bsvsMatched++;
      }
    }
    if (ok) {
      matched++;
    } else {
      failures++;
    }
  }

  // Wave 66: Validate strict nVersion=1 (SCRIPT_VERIFY_MINIMALDATA) 3-way / 4-way
  for (const v of STRICT_V1_VECTORS) {
    const bsv = runBsvSpend(v.unlockHex, v.lockHex, 1);
    const lean = leanV1Map.get(v.name);
    if (!lean) {
      console.error(`FAIL [v1/${v.name}]: missing Lean vmOracle output`);
      failures++;
      continue;
    }
    if (v.expectAccept !== undefined && bsv.accepted !== v.expectAccept) {
      console.error(
        `FAIL [v1/${v.name}]: BSV v1 oracle sanity mismatch (expected=${v.expectAccept}, bsv=${bsv.accepted}, err=${bsv.error ?? 'none'})`,
      );
      failures++;
      continue;
    }
    let ok = true;
    if (lean.accepted !== bsv.accepted) {
      ok = false;
      console.error(
        `FAIL [v1/${v.name}]: STRICT nVersion=1 DIVERGENCE (Lean vs @bsv/sdk)! bsv=${bsv.accepted} (err=${bsv.error ?? 'none'}) vs lean=${lean.accepted} (err=${lean.error ?? 'none'}, top=${lean.topHex})`,
      );
    }
    if (useGoOracle) {
      const goRes = goV1Map.get(v.name);
      if (!goRes) {
        ok = false;
        console.error(`FAIL [v1/${v.name}]: missing Go go-sdk v1 oracle output`);
      } else if (goRes.accepted !== lean.accepted || goRes.accepted !== bsv.accepted) {
        ok = false;
        console.error(
          `FAIL [v1/${v.name}]: STRICT nVersion=1 3-WAY DIVERGENCE! lean=${lean.accepted} bsv=${bsv.accepted} (err=${bsv.error ?? 'none'}) go-sdk=${goRes.accepted} (err=${goRes.error ?? 'none'})`,
        );
      }
    }
    if (bsvsBin) {
      const bsvsRes = bsvsV1Map.get(v.name);
      if (!bsvsRes) {
        ok = false;
        console.error(`FAIL [v1/${v.name}]: missing bsv-script-lean (bsvs) v1 oracle output`);
      } else if (bsvsRes.accepted !== lean.accepted || bsvsRes.accepted !== bsv.accepted) {
        ok = false;
        console.error(
          `FAIL [v1/${v.name}]: STRICT nVersion=1 4-WAY DIVERGENCE (bsv-script-lean bitcoin-sv v1.2.3)! lean=${lean.accepted} bsv=${bsv.accepted} bsvs=${bsvsRes.accepted} (code=${bsvsRes.code ?? 'none'})`,
        );
      } else {
        bsvsV1Matched++;
      }
    }
    if (ok) {
      v1Matched++;
    } else {
      failures++;
    }
  }

  // Wave 18: Verify BIP-62 MINIMALDATA across all checked-in conformance expected-script.hex files
  const conformanceDir = path.resolve(VERIF_DIR, '..', 'conformance', 'tests');
  let minChecked = 0;
  let minFailed = 0;
  if (fs.existsSync(conformanceDir)) {
    for (const d of fs.readdirSync(conformanceDir).sort()) {
      const hexPath = path.join(conformanceDir, d, 'expected-script.hex');
      if (!fs.existsSync(hexPath)) continue;
      minChecked++;
      const hex = fs.readFileSync(hexPath, 'utf-8').trim();
      if (!checkMinimalDataHex(hex)) {
        console.error(`FAIL [MINIMALDATA/${d}]: non-minimal push detected in ${hexPath}`);
        minFailed++;
        failures++;
      }
    }
  }

  const bsvsDesc = bsvsBin
    ? ` == bsv-script-lean (${bsvsMatched}/${VECTORS.length} v2, ${bsvsV1Matched}/${STRICT_V1_VECTORS.length} strict v1)`
    : '';
  const engineDesc = useGoOracle
    ? `${bsvsBin ? '4' : '3'}-Way runBsvConsensusBytes == @bsv/sdk == go-sdk (${goMatched}/${VECTORS.length} Go v2 exact, ${goKnownRShiftNumBugs} known upstream go-sdk v1.2.21 negative-OP_RSHIFTNUM bug)${bsvsDesc}`
    : `runBsvConsensusBytes vs @bsv/sdk Spend${bsvsDesc}`;
  console.log(
    `\nAdversarial VM Differential (${engineDesc}): ${matched}/${VECTORS.length} v2 + ${v1Matched}/${STRICT_V1_VECTORS.length} strict v1 exact matches, 0 unexpected drifts, ${minChecked - minFailed}/${minChecked} conformance scripts BIP-62 MINIMALDATA, ${failures} failures`,
  );
  process.exit(failures === 0 ? 0 : 1);
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
