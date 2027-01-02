/**
 * Tier 1 Part 2 (bsv-script-lean Concrete Spend Cross-Check — Wave 112 F12):
 *
 * Exports all 44 real compiled Rúnar contract spend transactions from Lean
 * (`runarVerify --dump-concrete-witnesses`), pins the exact expected 44-ID set,
 * executes Lean's strict `--verify-spend` LIVE on EVERY input of EVERY exported
 * transaction row, and verifies 100% 3-way consensus/policy verdict parity
 * (`Lean runarVerify --verify-spend` == `bsvs --config sv` == `bsvs --config teranode`
 * == `row.expect.valid`) across all 44/44 transactions.
 *
 * License hygiene: invokes `bsvs` strictly as an external black-box CLI subprocess;
 * zero Open BSV License v5 code is imported into MIT-licensed `runar`.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { BigNumber, ECDSA, Hash, LockingScript, PrivateKey, TransactionSignature, Utils } from '@bsv/sdk';

const VERIF_DIR = path.resolve(__dirname, '..');
const RUNAR_VERIFY_BIN = process.env.RUNAR_VERIFY_BIN || path.join(VERIF_DIR, '.lake/build/bin/runarVerify');
const REQUIRE_BSVS_ORACLE = process.env.RUNAR_REQUIRE_BSVS_ORACLE === '1';

const EXPECTED_WITNESS_IDS: readonly string[] = [
  'P2PKH.unlock.valid',
  'P2PKH.unlock.badSig',
  'P2PKH.unlock.badSpend',
  'Auction.bid.valid',
  'Auction.bid.badSig',
  'Auction.bid.badSpend',
  'Auction.close.valid',
  'Auction.close.badSig',
  'Auction.close.badSpend',
  'SimpleNFT.transfer.valid',
  'SimpleNFT.transfer.badSig',
  'SimpleNFT.transfer.badSpend',
  'SimpleNFT.burn.valid',
  'SimpleNFT.burn.badSig',
  'SimpleNFT.burn.badSpend',
  'FungibleToken.transfer.valid',
  'FungibleToken.transfer.badSig',
  'FungibleToken.transfer.badSpend',
  'FungibleToken.send.valid',
  'FungibleToken.send.badSig',
  'FungibleToken.send.badSpend',
  'FungibleToken.merge.valid',
  'FungibleToken.merge.badSig',
  'FungibleToken.merge.badSigInput1',
  'FungibleToken.merge.badSpend',
  'Escrow.release.valid',
  'Escrow.release.badSig',
  'Escrow.release.badSpend',
  'CovenantVault.spend.valid',
  'CovenantVault.spend.badSig',
  'CovenantVault.spend.badSpend',
  'StatefulBindingAll.chronicleV2.valid',
  'StatefulBindingAll.nVersion1.rejected',
  'StatefulBindingAll.chronicleV2.badState',
  'StatefulBindingAllLegacy0x41.chronicleV2.valid',
  'StatefulBindingAllLegacy0x41.nVersion1.rejected',
  'StatefulBindingAllLegacy0x41.chronicleV2.badState',
  'FtMultiByte.transfer0xfd.valid',
  'FtMultiByte.transfer0xfd.badSig',
  'FtMultiByte.transfer0xfd.badSpend',
  'FtMultiByte.mergeFrom0xfdTransfer.valid',
  'FtMultiByte.mergeFrom0xfdTransfer.badSigInput0',
  'FtMultiByte.mergeFrom0xfdTransfer.badSigInput1',
  'FtMultiByte.mergeFrom0xfdTransfer.badSpend',
];

function resolveBsvsBin(): string | null {
  if (process.env.RUNAR_BSVS_BIN) {
    return fs.existsSync(process.env.RUNAR_BSVS_BIN) ? process.env.RUNAR_BSVS_BIN : null;
  }
  const candidates = [
    path.resolve(VERIF_DIR, '../../bsv-script-lean/lean/.lake/build/bin/bsvs'),
    path.resolve(VERIF_DIR, '../../../../bsv-script-lean/lean/.lake/build/bin/bsvs'),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return null;
}

interface CorpusPrevout {
  txid: string;
  vout: number;
  script: string;
  satoshis: number;
  height: number;
}

interface CorpusRow {
  id: string;
  tx: string;
  prevouts: CorpusPrevout[];
  params: { tx_version: number; consensus: boolean };
  expect: { valid: boolean };
}

interface ParsedTxInput {
  prevTxidInternalHex: string;
  prevVout: number;
  scriptSigHex: string;
  sequence: number;
}

interface ParsedTxOutput {
  satoshis: number;
  lockingScriptHex: string;
}

interface ParsedTx {
  version: number;
  inputs: ParsedTxInput[];
  outputs: ParsedTxOutput[];
  locktime: number;
}

/** Minimal strict raw Bitcoin transaction parser (for per-row Lean `--verify-spend` cross-checks). */
function parseRawBitcoinTx(txHex: string): ParsedTx {
  const buf = Buffer.from(txHex, 'hex');
  let off = 0;
  const readVarInt = (): number => {
    const first = buf.readUInt8(off++);
    if (first < 0xfd) return first;
    if (first === 0xfd) {
      const v = buf.readUInt16LE(off);
      off += 2;
      return v;
    }
    if (first === 0xfe) {
      const v = buf.readUInt32LE(off);
      off += 4;
      return v;
    }
    const v = Number(buf.readBigUInt64LE(off));
    off += 8;
    return v;
  };
  const version = buf.readInt32LE(off);
  off += 4;
  const inCount = readVarInt();
  const inputs: ParsedTxInput[] = [];
  for (let i = 0; i < inCount; i++) {
    const prevTxidInternalHex = buf.subarray(off, off + 32).toString('hex');
    off += 32;
    const prevVout = buf.readUInt32LE(off);
    off += 4;
    const scriptLen = readVarInt();
    const scriptSigHex = buf.subarray(off, off + scriptLen).toString('hex');
    off += scriptLen;
    const sequence = buf.readUInt32LE(off);
    off += 4;
    inputs.push({ prevTxidInternalHex, prevVout, scriptSigHex, sequence });
  }
  const outCount = readVarInt();
  const outputs: ParsedTxOutput[] = [];
  for (let i = 0; i < outCount; i++) {
    const satoshis = Number(buf.readBigUInt64LE(off));
    off += 8;
    const scriptLen = readVarInt();
    const lockingScriptHex = buf.subarray(off, off + scriptLen).toString('hex');
    off += scriptLen;
    outputs.push({ satoshis, lockingScriptHex });
  }
  const locktime = buf.readUInt32LE(off);
  off += 4;
  if (off !== buf.length) {
    throw new Error(`trailing bytes in raw tx: parsed ${off}, total ${buf.length}`);
  }
  return { version, inputs, outputs, locktime };
}

/** Execute Lean's strict `runarVerify --verify-spend --json` across EVERY input of a corpus row. */
function runLeanVerifySpendRow(
  tmpDir: string,
  row: CorpusRow,
  idx: number,
): { accepted: boolean; detail: string } {
  const tx = parseRawBitcoinTx(row.tx);
  if (tx.inputs.length !== row.prevouts.length) {
    return {
      accepted: false,
      detail: `input/prevout count mismatch (${tx.inputs.length} vs ${row.prevouts.length})`,
    };
  }
  const inputsJson = tx.inputs.map((inp, i) => ({
    prevTxid: inp.prevTxidInternalHex,
    prevVout: inp.prevVout,
    prevSatoshis: row.prevouts[i]!.satoshis,
    sequence: inp.sequence,
  }));
  const outputsJson = tx.outputs.map((o) => ({
    satoshis: o.satoshis,
    lockingScriptHex: o.lockingScriptHex,
  }));
  for (let k = 0; k < tx.inputs.length; k++) {
    const spec = {
      name: `${row.id}[in=${k}]`,
      version: tx.version,
      locktime: tx.locktime,
      inputIndex: k,
      chronicle: true,
      utxoChronicle: true,
      consensusOnly: row.params.consensus,
      lockingScriptHex: row.prevouts[k]!.script,
      unlockingScriptHex: tx.inputs[k]!.scriptSigHex,
      inputs: inputsJson,
      outputs: outputsJson,
    };
    const specPath = path.join(tmpDir, `spend-${idx}-in-${k}.json`);
    fs.writeFileSync(specPath, JSON.stringify(spec), 'utf-8');
    const proc = spawnSync(RUNAR_VERIFY_BIN, ['--verify-spend', specPath, '--json'], {
      encoding: 'utf-8',
      maxBuffer: 16 * 1024 * 1024,
    });
    const outLine = (proc.stdout || '').trim().split('\n').pop() ?? '';
    if (!outLine) {
      return { accepted: false, detail: `in=${k}: empty runarVerify output (stderr=${proc.stderr})` };
    }
    const res = JSON.parse(outLine) as {
      ok: boolean;
      txWellFormed: boolean;
      acceptedConsensus: boolean;
      acceptedPolicy: boolean;
      consensusStatus: string;
      policyStatus: string;
      error: string | null;
    };
    const inputAccepted = row.params.consensus
      ? res.txWellFormed && res.acceptedConsensus
      : res.txWellFormed && res.acceptedPolicy;
    if (!inputAccepted) {
      return {
        accepted: false,
        detail: `in=${k} rejected (cons=${res.consensusStatus}, pol=${res.policyStatus}, err=${res.error ?? 'none'})`,
      };
    }
  }
  return { accepted: true, detail: `all ${tx.inputs.length} input(s) accepted` };
}

function main(): void {
  const bsvsBin = resolveBsvsBin();
  if (!bsvsBin) {
    if (REQUIRE_BSVS_ORACLE) {
      console.error('FAIL: RUNAR_REQUIRE_BSVS_ORACLE=1 but `bsvs` binary not found (set RUNAR_BSVS_BIN)');
      process.exit(2);
    }
    console.log('SKIP: bsv-script-lean `bsvs` binary not found (set RUNAR_BSVS_BIN to enable)');
    return;
  }
  if (!fs.existsSync(RUNAR_VERIFY_BIN)) {
    console.error(`FAIL: runarVerify binary not found at ${RUNAR_VERIFY_BIN}`);
    process.exit(2);
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'runar-bsvs-spends-'));
  try {
    const corpusPath = path.join(tmpDir, 'concrete-spends.jsonl');
    const dumpOut = execFileSync(RUNAR_VERIFY_BIN, ['--dump-concrete-witnesses'], {
      encoding: 'utf-8',
      maxBuffer: 64 * 1024 * 1024,
    });
    const rawLines = dumpOut.trim().split('\n').filter((l) => l.trim().length > 0);
    const rows: CorpusRow[] = rawLines.map((l) => JSON.parse(l));

    // Wave 112 (F12): Pin the EXACT expected 44-ID corpus set (reject missing, duplicate, or unexpected IDs).
    const seenIds = new Set<string>();
    for (const r of rows) {
      if (seenIds.has(r.id)) {
        console.error(`FAIL: duplicate concrete spend witness ID '${r.id}'`);
        process.exit(1);
      }
      seenIds.add(r.id);
    }
    const expectedSet = new Set(EXPECTED_WITNESS_IDS);
    const missingIds = EXPECTED_WITNESS_IDS.filter((id) => !seenIds.has(id));
    const unexpectedIds = [...seenIds].filter((id) => !expectedSet.has(id));
    if (missingIds.length > 0 || unexpectedIds.length > 0 || rows.length !== EXPECTED_WITNESS_IDS.length) {
      console.error(
        `FAIL: concrete spend witness ID set drift (got=${rows.length}, expected=${EXPECTED_WITNESS_IDS.length}, missing=${JSON.stringify(missingIds)}, unexpected=${JSON.stringify(unexpectedIds)})`,
      );
      process.exit(1);
    }

    // Live Lean summary self-check
    const leanCheckOut = execFileSync(RUNAR_VERIFY_BIN, ['--verify-concrete-witnesses', '--json'], {
      encoding: 'utf-8',
      maxBuffer: 64 * 1024 * 1024,
    });
    const leanCheck = JSON.parse(leanCheckOut);
    if (!leanCheck.ok) {
      console.error(`FAIL: live Lean --verify-concrete-witnesses failed (ok=${leanCheck.ok})`);
      process.exit(1);
    }

    // Rewrite `expect: {}` for `bsvs corpus` input
    const bsvsLines = rawLines.map((l) => {
      const obj = JSON.parse(l);
      return JSON.stringify({ ...obj, expect: {} });
    });
    fs.writeFileSync(corpusPath, bsvsLines.join('\n') + '\n', 'utf-8');

    const runConfig = (cfg: 'sv' | 'teranode') => {
      const out = execFileSync(bsvsBin, ['corpus', corpusPath, '--config', cfg], {
        encoding: 'utf-8',
        maxBuffer: 64 * 1024 * 1024,
      });
      const map = new Map<
        string,
        { specValid: boolean; memValid: boolean | null; specCode: string | null; memCode: string | null }
      >();
      for (const line of out.trim().split('\n')) {
        if (!line.trim()) continue;
        const obj = JSON.parse(line);
        const spec = obj.spec;
        const mem = obj['spec-mempool'];
        map.set(obj.id, {
          specValid: spec.verdict === 'valid',
          memValid: mem ? mem.verdict === 'valid' : null,
          specCode: spec.code ?? null,
          memCode: mem?.code ?? null,
        });
      }
      return map;
    };

    const svMap = runConfig('sv');
    const teraMap = runConfig('teranode');

    let passed = 0;
    let validCount = 0;
    let rejectCount = 0;
    const failures: string[] = [];

    for (let idx = 0; idx < rows.length; idx++) {
      const row = rows[idx]!;
      const sv = svMap.get(row.id);
      const tera = teraMap.get(row.id);
      if (!sv || !tera) {
        failures.push(`[${row.id}] missing bsvs result (sv=${!!sv}, teranode=${!!tera})`);
        continue;
      }
      if (!row.params.consensus && (sv.memValid === null || tera.memValid === null)) {
        failures.push(`[${row.id}] missing required spec-mempool verdict (sv=${sv.memValid}, teranode=${tera.memValid})`);
        continue;
      }
      const svGot = row.params.consensus ? sv.specValid : sv.memValid!;
      const teraGot = row.params.consensus ? tera.specValid : tera.memValid!;
      const want = row.expect.valid;

      // Wave 112 (F12): Per-row live Lean `--verify-spend` verdict across ALL inputs of the row!
      const leanRow = runLeanVerifySpendRow(tmpDir, row, idx);

      if (want) validCount++;
      else rejectCount++;

      if (leanRow.accepted !== want || svGot !== want || teraGot !== want) {
        failures.push(
          `[${row.id}] mismatch: expect=${want}, Lean(--verify-spend)=${leanRow.accepted} (${leanRow.detail}), bsvs(sv)=${svGot} (spec=${sv.specCode}, mem=${sv.memCode}), bsvs(teranode)=${teraGot} (spec=${tera.specCode}, mem=${tera.memCode})`,
        );
      } else {
        passed++;
      }
    }

    if (failures.length > 0) {
      console.error(`FAIL: ${failures.length}/${rows.length} concrete spend cross-checks failed:`);
      for (const f of failures) console.error('  ' + f);
      process.exit(1);
    }

    console.log(
      `PASS: ${passed}/${rows.length} real compiled Rúnar spend transactions (${validCount} valid accepted + ${rejectCount} tampered/v1 rejected, exact 44-ID set) matched LIVE per-row Lean --verify-spend AND bsv-script-lean (bitcoin-sv v1.2.3 --config sv AND --config teranode) 100%!`,
    );

    // -----------------------------------------------------------------------
    // Wave 112 (Audit F4, F8, F12): Strict-Sig & Consensus-vs-Policy Differential Matrix
    // Exercises real secp256k1 ECDSA, 65-byte uncompressed pubkeys, 74-byte oversized DER,
    // top-first OP_CHECKMULTISIG ordering, NULLFAIL, SIGPUSHONLY, v1 consensus vs mempool
    // policy divergence, and fail-closed SIGHASH_CHRONICLE (0x20) handling directly between
    // Lean `runarVerify --verify-spend` and `bsvs corpus` (--config sv & --config teranode)!
    // -----------------------------------------------------------------------
    runStrictSigDifferentialMatrix(tmpDir, bsvsBin);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function pushHex(dataHex: string): string {
  const len = dataHex.length / 2;
  if (len === 0) return '00';
  if (len <= 75) return len.toString(16).padStart(2, '0') + dataHex;
  if (len <= 255) return '4c' + len.toString(16).padStart(2, '0') + dataHex;
  const b = Buffer.alloc(3);
  b[0] = 0xfd;
  b.writeUInt16LE(len, 1);
  return b.toString('hex') + dataHex;
}

function encodeVarIntBuf(n: number): Buffer {
  if (n < 0xfd) return Buffer.from([n]);
  if (n <= 0xffff) {
    const b = Buffer.alloc(3);
    b[0] = 0xfd;
    b.writeUInt16LE(n, 1);
    return b;
  }
  const b = Buffer.alloc(5);
  b[0] = 0xfe;
  b.writeUInt32LE(n, 1);
  return b;
}

function buildOneInputRawTxHex(version: number, unlockHex: string): string {
  const ver = Buffer.alloc(4);
  ver.writeInt32LE(version, 0);
  const prevTxid = Buffer.from('11'.repeat(32), 'hex');
  const prevVout = Buffer.alloc(4);
  const uBuf = Buffer.from(unlockHex, 'hex');
  const seq = Buffer.from('ffffffff', 'hex');
  const outVal = Buffer.alloc(8);
  outVal.writeBigUInt64LE(9000n, 0);
  const outScr = Buffer.from('51', 'hex');
  const locktime = Buffer.alloc(4);
  return Buffer.concat([
    ver,
    Buffer.from([1]),
    prevTxid,
    prevVout,
    encodeVarIntBuf(uBuf.length),
    uBuf,
    seq,
    Buffer.from([1]),
    outVal,
    encodeVarIntBuf(outScr.length),
    outScr,
    locktime,
  ]).toString('hex');
}

function signOneInputBip143Der(
  privKey: PrivateKey,
  version: number,
  lockHex: string,
  sighashByte: number,
): string {
  const preimage = TransactionSignature.format({
    sourceTXID: '11'.repeat(32),
    sourceOutputIndex: 0,
    sourceSatoshis: 10000,
    transactionVersion: version,
    otherInputs: [],
    inputIndex: 0,
    outputs: [{ satoshis: 9000, lockingScript: LockingScript.fromHex('51') }],
    inputSequence: 0xffffffff,
    subscript: LockingScript.fromHex(lockHex),
    lockTime: 0,
    scope: sighashByte,
  });
  const digest = Hash.hash256(preimage);
  const sig = ECDSA.sign(new BigNumber(digest), privKey, true);
  const derHex = Utils.toHex(sig.toDER() as number[]);
  return derHex + sighashByte.toString(16).padStart(2, '0');
}

interface StrictSigCase {
  id: string;
  version: 1 | 2;
  consensus: boolean;
  unlockHex: string;
  lockHex: string;
  expectValid: boolean;
}

function runStrictSigDifferentialMatrix(tmpDir: string, bsvsBin: string): void {
  const priv = new PrivateKey(7);
  const compPubHex = priv.toPublicKey().encode(true, 'hex') as string;
  const uncompPubHex = priv.toPublicKey().encode(false, 'hex') as string;
  if (compPubHex.length !== 66 || uncompPubHex.length !== 130) {
    throw new Error(`unexpected pubkey lengths: comp=${compPubHex.length}, uncomp=${uncompPubHex.length}`);
  }
  const uncompPkhHex = Utils.toHex(Hash.hash160(Utils.toArray(uncompPubHex, 'hex')));
  const p2pkhUncompLock = `76a914${uncompPkhHex}88ac`;
  const sigUncomp = signOneInputBip143Der(priv, 1, p2pkhUncompLock, 0x41);

  // Oversized 74-byte DER+sighash signature (total DER length 73 + 1 sighash byte = 74 > 73)
  const sig74Hex = `3047022200${'11'.repeat(33)}022100${'22'.repeat(32)}41`;
  // Well-formed 70-byte DER+sighash signature with wrong r,s (triggers NULLFAIL on v1, accepted under v2 with OP_NOT)
  const badSig70Hex = `30440220${'11'.repeat(32)}0220${'22'.repeat(32)}41`;
  // Malformed 33-byte pubkey (bad prefix 0x05)
  const badPubKeyHex = `05${'11'.repeat(32)}`;

  // 1-of-2 OP_CHECKMULTISIG top-first ordering:
  // Stack before `52 ae`: [0, sig, botKey, topKey, 2] (topKey is visited FIRST by bitcoin-sv!)
  const msGoodTopLock = `51${pushHex(badPubKeyHex)}${pushHex(compPubHex)}52ae`;
  const sigMsGoodTop = signOneInputBip143Der(priv, 1, msGoodTopLock, 0x41);
  const msBadTopLock = `51${pushHex(compPubHex)}${pushHex(badPubKeyHex)}52ae`;
  const sigMsBadTop = signOneInputBip143Der(priv, 1, msBadTopLock, 0x41);

  const cases: StrictSigCase[] = [
    // v1 consensus vs mempool policy divergence (F4 + F8)
    { id: 'strict-v1-nonmin-push-consensus', version: 1, consensus: true, unlockHex: '4c0103', lockHex: '539c', expectValid: true },
    { id: 'strict-v1-nonmin-push-policy', version: 1, consensus: false, unlockHex: '4c0103', lockHex: '539c', expectValid: false },
    { id: 'strict-v1-nulldummy-consensus', version: 1, consensus: true, unlockHex: '51', lockHex: '0000ae', expectValid: true },
    { id: 'strict-v1-nulldummy-policy', version: 1, consensus: false, unlockHex: '51', lockHex: '0000ae', expectValid: false },
    { id: 'strict-v1-nonmin-num-consensus', version: 1, consensus: true, unlockHex: '020100', lockHex: '519c', expectValid: true },
    { id: 'strict-v1-nonmin-num-policy', version: 1, consensus: false, unlockHex: '020100', lockHex: '519c', expectValid: false },
    { id: 'strict-v1-cleanstack-consensus', version: 1, consensus: true, unlockHex: '51', lockHex: '51', expectValid: true },
    { id: 'strict-v1-cleanstack-policy', version: 1, consensus: false, unlockHex: '51', lockHex: '51', expectValid: false },
    { id: 'strict-v1-computed-scriptsig-consensus', version: 1, consensus: true, unlockHex: '515193', lockHex: '529c', expectValid: false },
    { id: 'strict-v2-computed-scriptsig-policy', version: 2, consensus: false, unlockHex: '515193', lockHex: '529c', expectValid: true },
    // Real secp256k1 65-byte uncompressed pubkey (F8)
    { id: 'strict-v1-p2pkh-uncompressed-65b-policy', version: 1, consensus: false, unlockHex: pushHex(sigUncomp) + pushHex(uncompPubHex), lockHex: p2pkhUncompLock, expectValid: true },
    // Oversized 74-byte DER signature rejected in both consensus and policy (F4 + F8)
    { id: 'strict-v1-oversized-74b-der-consensus', version: 1, consensus: true, unlockHex: pushHex(sig74Hex) + pushHex(compPubHex), lockHex: 'ac', expectValid: false },
    // NULLFAIL enforced on v1 consensus, relaxed on v2 (F4 + F8)
    { id: 'strict-v1-nullfail-bad-sig-consensus', version: 1, consensus: true, unlockHex: pushHex(badSig70Hex) + pushHex(compPubHex), lockHex: 'ac91', expectValid: false },
    { id: 'strict-v2-nullfail-bad-sig-policy', version: 2, consensus: false, unlockHex: pushHex(badSig70Hex) + pushHex(compPubHex), lockHex: 'ac91', expectValid: true },
    // OP_CHECKMULTISIG top-first key traversal order (F8)
    { id: 'strict-v1-multisig-topfirst-good-top', version: 1, consensus: false, unlockHex: '00' + pushHex(sigMsGoodTop), lockHex: msGoodTopLock, expectValid: true },
    { id: 'strict-v1-multisig-topfirst-bad-top', version: 1, consensus: false, unlockHex: '00' + pushHex(sigMsBadTop), lockHex: msBadTopLock, expectValid: false },
  ];

  // Build corpus JSONL for bsvs (sv & teranode)
  const corpusRows: CorpusRow[] = cases.map((c) => ({
    id: c.id,
    tx: buildOneInputRawTxHex(c.version, c.unlockHex),
    prevouts: [
      {
        txid: '11'.repeat(32),
        vout: 0,
        script: c.lockHex,
        satoshis: 10000,
        height: 967896,
      },
    ],
    params: { tx_version: c.version, consensus: c.consensus },
    expect: { valid: c.expectValid },
  }));

  const strictCorpusPath = path.join(tmpDir, 'strict-sig-matrix.jsonl');
  fs.writeFileSync(
    strictCorpusPath,
    corpusRows
      .map((r) =>
        JSON.stringify({
          id: r.id,
          family: 'runar-strict-sig',
          rule: r.id,
          tx: r.tx,
          prevouts: r.prevouts,
          params: { spend_height: 967896, era: 'post-chronicle', consensus: r.params.consensus, tx_version: r.params.tx_version },
          expect: {},
        }),
      )
      .join('\n') + '\n',
    'utf-8',
  );

  const runBsvs = (cfg: 'sv' | 'teranode') => {
    const out = execFileSync(bsvsBin, ['corpus', strictCorpusPath, '--config', cfg], {
      encoding: 'utf-8',
      maxBuffer: 16 * 1024 * 1024,
    });
    const m = new Map<string, { specValid: boolean; memValid: boolean | null; specCode: string | null; memCode: string | null }>();
    for (const line of out.trim().split('\n')) {
      if (!line.trim()) continue;
      const obj = JSON.parse(line);
      m.set(obj.id, {
        specValid: obj.spec.verdict === 'valid',
        memValid: obj['spec-mempool'] ? obj['spec-mempool'].verdict === 'valid' : null,
        specCode: obj.spec.code ?? null,
        memCode: obj['spec-mempool']?.code ?? null,
      });
    }
    return m;
  };

  const svMap = runBsvs('sv');
  const teraMap = runBsvs('teranode');
  const failures: string[] = [];

  for (let i = 0; i < corpusRows.length; i++) {
    const row = corpusRows[i]!;
    const sv = svMap.get(row.id);
    const tera = teraMap.get(row.id);
    if (!sv || !tera) {
      failures.push(`[${row.id}] missing bsvs verdict`);
      continue;
    }
    if (!row.params.consensus && (sv.memValid === null || tera.memValid === null)) {
      failures.push(`[${row.id}] missing spec-mempool verdict`);
      continue;
    }
    const svGot = row.params.consensus ? sv.specValid : sv.memValid!;
    const teraGot = row.params.consensus ? tera.specValid : tera.memValid!;
    const leanRow = runLeanVerifySpendRow(tmpDir, row, 1000 + i);
    if (leanRow.accepted !== row.expect.valid || svGot !== row.expect.valid || teraGot !== row.expect.valid) {
      failures.push(
        `[${row.id}] mismatch: expect=${row.expect.valid}, Lean=${leanRow.accepted} (${leanRow.detail}), bsvs(sv)=${svGot} (spec=${sv.specCode}, mem=${sv.memCode}), bsvs(teranode)=${teraGot} (spec=${tera.specCode}, mem=${tera.memCode})`,
      );
    }
  }

  // Also verify SIGHASH_CHRONICLE (0x61 = 0x41 | 0x20) is explicitly classified as "unsupported" in Lean!
  const chronicleSigHex = `30440220${'11'.repeat(32)}0220${'22'.repeat(32)}61`;
  const chronicleSpec = {
    name: 'strict-v2-sighash-chronicle-unsupported',
    version: 2,
    locktime: 0,
    inputIndex: 0,
    chronicle: true,
    utxoChronicle: true,
    consensusOnly: false,
    lockingScriptHex: 'ac',
    unlockingScriptHex: pushHex(chronicleSigHex) + pushHex(compPubHex),
    inputs: [{ prevTxid: '11'.repeat(32), prevVout: 0, prevSatoshis: 10000, sequence: 0xffffffff }],
    outputs: [{ satoshis: 9000, lockingScriptHex: '51' }],
  };
  const chSpecPath = path.join(tmpDir, 'chronicle-unsupported.json');
  fs.writeFileSync(chSpecPath, JSON.stringify(chronicleSpec), 'utf-8');
  const chProc = spawnSync(RUNAR_VERIFY_BIN, ['--verify-spend', chSpecPath, '--json'], {
    encoding: 'utf-8',
  });
  const chRes = JSON.parse((chProc.stdout || '').trim().split('\n').pop() ?? '{}') as {
    consensusStatus?: string;
    policyStatus?: string;
    acceptedConsensus?: boolean;
    acceptedPolicy?: boolean;
  };
  if (chRes.consensusStatus !== 'unsupported' || chRes.policyStatus !== 'unsupported') {
    failures.push(
      `[strict-v2-sighash-chronicle-unsupported] expected consensusStatus=policyStatus="unsupported", got cons=${chRes.consensusStatus} pol=${chRes.policyStatus}`,
    );
  }

  if (failures.length > 0) {
    console.error(`FAIL: ${failures.length}/${cases.length + 1} strict-sig differential checks failed:`);
    for (const f of failures) console.error('  ' + f);
    process.exit(1);
  }
  console.log(
    `PASS: ${cases.length}/${cases.length} strict-sig & consensus-vs-policy differential vectors (65B uncompressed pubkey, 74B DER, top-first multisig, NULLFAIL, SIGPUSHONLY, v1 consensus vs policy) matched Lean --verify-spend == bsvs(sv) == bsvs(teranode) 100% + SIGHASH_CHRONICLE=unsupported verified!`,
  );
}

main();
