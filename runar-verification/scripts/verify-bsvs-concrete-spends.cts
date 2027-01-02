/**
 * Tier 1 Part 2 (bsv-script-lean Concrete Spend Cross-Check):
 *
 * Exports all 33 real compiled Rúnar contract spend transactions from Lean
 * (`runarVerify --dump-concrete-witnesses`) — 10 flagship contracts × (1 valid +
 * 2 tampered) at strict nVersion=1 PLUS 3 Chronicle `@bindingVariant all`
 * transactions (nVersion=2 accepted, nVersion=1 rejected, tampered rejected) —
 * and verifies 100% consensus/policy verdict parity against `bsv-script-lean`'s
 * black-box `bsvs corpus` CLI under BOTH `--config sv` (bitcoin-sv v1.2.3) AND
 * `--config teranode`.
 *
 * License hygiene: invokes `bsvs` strictly as an external black-box CLI subprocess;
 * zero Open BSV License v5 code is imported into MIT-licensed `runar`.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const VERIF_DIR = path.resolve(__dirname, '..');
const RUNAR_VERIFY_BIN = process.env.RUNAR_VERIFY_BIN || path.join(VERIF_DIR, '.lake/build/bin/runarVerify');
const REQUIRE_BSVS_ORACLE = process.env.RUNAR_REQUIRE_BSVS_ORACLE === '1';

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

interface CorpusRow {
  id: string;
  params: { tx_version: number; consensus: boolean };
  expect: { valid: boolean };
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
    // Wave 105 (F12): Enforce full corpus count (>= 44), unique row IDs, live Lean witness
    // self-check, and strict mempool verdict presence (no silent fallback to consensus!).
    if (rawLines.length < 44) {
      console.error(`FAIL: expected at least 44 concrete spend witnesses, got ${rawLines.length}`);
      process.exit(1);
    }
    const rows: CorpusRow[] = rawLines.map((l) => JSON.parse(l));
    const seenIds = new Set<string>();
    for (const r of rows) {
      if (seenIds.has(r.id)) {
        console.error(`FAIL: duplicate concrete spend witness ID '${r.id}'`);
        process.exit(1);
      }
      seenIds.add(r.id);
    }
    // Live Lean verdict check in the same pass (F12: do not rely solely on static `expect.valid`).
    const leanCheckOut = execFileSync(RUNAR_VERIFY_BIN, ['--verify-concrete-witnesses', '--json'], {
      encoding: 'utf-8',
      maxBuffer: 64 * 1024 * 1024,
    });
    const leanCheck = JSON.parse(leanCheckOut);
    if (!leanCheck.ok) {
      console.error(`FAIL: live Lean --verify-concrete-witnesses failed (ok=${leanCheck.ok})`);
      process.exit(1);
    }
    // Rewrite `expect: {}` for `bsvs corpus` input (bsvs expects its own expect schema or empty object)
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
      const map = new Map<string, { specValid: boolean; memValid: boolean | null; specCode: string | null; memCode: string | null }>();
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

    for (const row of rows) {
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
      if (want) validCount++;
      else rejectCount++;

      if (svGot !== want || teraGot !== want) {
        failures.push(
          `[${row.id}] mismatch: Lean/expect=${want}, bsvs(sv)=${svGot} (spec=${sv.specCode}, mem=${sv.memCode}), bsvs(teranode)=${teraGot} (spec=${tera.specCode}, mem=${tera.memCode})`,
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
      `PASS: ${passed}/${rows.length} real compiled Rúnar spend transactions (${validCount} valid accepted + ${rejectCount} tampered/v1 rejected) matched bsv-script-lean (bitcoin-sv v1.2.3 --config sv AND --config teranode) 100%!`,
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main();
