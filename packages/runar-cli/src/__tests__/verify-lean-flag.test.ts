// ---------------------------------------------------------------------------
// Tests for `runar compile --verify-lean` (Wave 12 + Wave 23)
// ---------------------------------------------------------------------------

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';
import { compileCommand } from '../commands/compile.js';

const P2PKH_CONTRACT = `
import { SmartContract, assert, PubKey, Sig, Addr, hash160, checkSig } from 'runar-lang';

export class P2PKH extends SmartContract {
  readonly pubKeyHash: Addr;

  constructor(pubKeyHash: Addr) {
    super(pubKeyHash);
    this.pubKeyHash = pubKeyHash;
  }

  public unlock(sig: Sig, pubKey: PubKey) {
    assert(hash160(pubKey) === this.pubKeyHash);
    assert(checkSig(sig, pubKey));
  }
}
`;

function makeStubVerifier(dir: string, filename: string, jsonPayload: object, exitCode = 0): string {
  const scriptPath = path.join(dir, filename);
  const body = `#!/usr/bin/env node
const args = process.argv.slice(2);
const fs = require('node:fs');
if (args.includes('--hex')) {
  console.error('unexpected --hex argv (must pass script.hex file to avoid E2BIG)');
  process.exit(3);
}
const positional = args.filter(a => !a.startsWith('--'));
const irPath = positional[0];
const hexPath = positional[1];
const ir = JSON.parse(fs.readFileSync(irPath, 'utf-8'));
const hex = fs.readFileSync(hexPath, 'utf-8').trim();
if (!ir || !ir.contractName || !hex || !/^[0-9a-f]+$/i.test(hex)) {
  console.error('invalid IR or script.hex');
  process.exit(2);
}
const payload = ${JSON.stringify(jsonPayload)};
payload.sawFoldFlag = args.includes('--fold');
process.stdout.write(JSON.stringify(payload) + '\\n');
process.exit(${exitCode});
`;
  fs.writeFileSync(scriptPath, body, { mode: 0o755 });
  return scriptPath;
}

describe('runar compile --verify-lean', () => {
  let tmpDir: string;
  let origEnv: string | undefined;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'runar-cli-verify-lean-'));
    origEnv = process.env['RUNAR_VERIFY_BIN'];
    process.exitCode = undefined;
  });

  afterEach(() => {
    if (origEnv === undefined) {
      delete process.env['RUNAR_VERIFY_BIN'];
    } else {
      process.env['RUNAR_VERIFY_BIN'] = origEnv;
    }
    process.exitCode = undefined;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('certifies a valid contract via script.hex file and binds scriptSha256 in leanCertificate (Fold-ON)', async () => {
    const srcPath = path.join(tmpDir, 'P2PKH.runar.ts');
    const outDir = path.join(tmpDir, 'out');
    fs.writeFileSync(srcPath, P2PKH_CONTRACT, 'utf-8');

    const stub = makeStubVerifier(tmpDir, 'stub-pass.js', {
      name: 'P2PKH',
      ok: true,
      byteMatch: true,
      certified: true,
      compiledBytes: 25,
      certificate: {
        theorem: 'RunarVerification.ANF.ConstantFold.compileSafe_foldOn_compSim_cf_acceptAgrees',
        deployment: 'canonical-ctor',
        fold: 'fold-on',
        compilerAxioms: 0,
        nativeDecideInTCB: false,
      },
      error: null,
    });
    process.env['RUNAR_VERIFY_BIN'] = stub;

    await compileCommand([srcPath], { output: outDir, verifyLean: true });
    expect(process.exitCode).toBeUndefined();

    const artifact = JSON.parse(fs.readFileSync(path.join(outDir, 'P2PKH.runar.json'), 'utf-8'));
    const expectedSha = crypto.createHash('sha256').update(Buffer.from(artifact.script, 'hex')).digest('hex');
    expect(artifact.leanCertificate).toEqual({
      theorem: 'RunarVerification.ANF.ConstantFold.compileSafe_foldOn_compSim_cf_acceptAgrees',
      deployment: 'canonical-ctor',
      fold: 'fold-on',
      compilerAxioms: 0,
      nativeDecideInTCB: false,
      scriptSha256: expectedSha,
    });
  });

  it('supports --from-ir --verify-lean and attaches scriptSha256-bound leanCertificate', async () => {
    const srcPath = path.join(tmpDir, 'P2PKH.runar.ts');
    const irOutDir = path.join(tmpDir, 'ir-out');
    const fromIrOutDir = path.join(tmpDir, 'from-ir-out');
    fs.writeFileSync(srcPath, P2PKH_CONTRACT, 'utf-8');

    // First emit an artifact with ANF IR
    await compileCommand([srcPath], { output: irOutDir, ir: true, disableConstantFolding: true });
    expect(process.exitCode).toBeUndefined();
    const emittedArtifact = JSON.parse(fs.readFileSync(path.join(irOutDir, 'P2PKH.runar.json'), 'utf-8'));
    const irPath = path.join(tmpDir, 'p2pkh.ir.json');
    fs.writeFileSync(irPath, JSON.stringify(emittedArtifact.ir.anf), 'utf-8');

    const stub = makeStubVerifier(tmpDir, 'stub-from-ir.js', {
      name: 'P2PKH',
      ok: true,
      byteMatch: true,
      certified: true,
      compiledBytes: 25,
      certificate: {
        theorem: 'RunarVerification.Stack.CompSim.compileSafe_compSim_cf_acceptAgrees',
        deployment: 'canonical-ctor',
        fold: 'fold-off',
        compilerAxioms: 0,
        nativeDecideInTCB: false,
      },
      error: null,
    });
    process.env['RUNAR_VERIFY_BIN'] = stub;

    await compileCommand([], {
      output: fromIrOutDir,
      fromIr: irPath,
      verifyLean: true,
      disableConstantFolding: true,
    });
    expect(process.exitCode).toBeUndefined();

    const artifact = JSON.parse(fs.readFileSync(path.join(fromIrOutDir, 'p2pkh.ir.json'), 'utf-8'));
    const expectedSha = crypto.createHash('sha256').update(Buffer.from(artifact.script, 'hex')).digest('hex');
    expect(artifact.leanCertificate).toEqual({
      theorem: 'RunarVerification.Stack.CompSim.compileSafe_compSim_cf_acceptAgrees',
      deployment: 'canonical-ctor',
      fold: 'fold-off',
      compilerAxioms: 0,
      nativeDecideInTCB: false,
      scriptSha256: expectedSha,
    });
  });

  it('fails compilation with exit code 1 when Lean verifier rejects an uncertified contract', async () => {
    const srcPath = path.join(tmpDir, 'P2PKH.runar.ts');
    const outDir = path.join(tmpDir, 'out');
    fs.writeFileSync(srcPath, P2PKH_CONTRACT, 'utf-8');

    const stub = makeStubVerifier(
      tmpDir,
      'stub-reject.js',
      {
        name: 'P2PKH',
        ok: false,
        byteMatch: true,
        certified: false,
        compiledBytes: 25,
        certificate: null,
        error: 'Byte-exact match, but contract did not match a zero-axiom CompSim gate',
      },
      1,
    );
    process.env['RUNAR_VERIFY_BIN'] = stub;

    await compileCommand([srcPath], { output: outDir, verifyLean: true, disableConstantFolding: true });
    expect(process.exitCode).toBe(1);
    expect(fs.existsSync(path.join(outDir, 'P2PKH.runar.json'))).toBe(false);
  });

  it('fails clearly when RUNAR_VERIFY_BIN points to a missing binary', async () => {
    const srcPath = path.join(tmpDir, 'P2PKH.runar.ts');
    const outDir = path.join(tmpDir, 'out');
    fs.writeFileSync(srcPath, P2PKH_CONTRACT, 'utf-8');
    process.env['RUNAR_VERIFY_BIN'] = path.join(tmpDir, 'nonexistent-runarVerify');

    await compileCommand([srcPath], { output: outDir, verifyLean: true });
    expect(process.exitCode).toBe(1);
  });
});
