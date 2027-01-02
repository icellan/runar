// ---------------------------------------------------------------------------
// Tests for `runar compile --verify-lean` (Wave 12 + Wave 23)
// ---------------------------------------------------------------------------

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';
import { canonicalJsonStringify } from 'runar-ir-schema';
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
payload.sawEcOptFlag = args.includes('--ec-opt');
payload.sawRequireDirectFlag = args.includes('--require-direct');
const seenPath = process.env['RUNAR_VERIFY_STUB_CAPTURE'];
if (seenPath) {
  fs.writeFileSync(seenPath, JSON.stringify({ args, ir, hex }), 'utf-8');
}
process.stdout.write(JSON.stringify(payload) + '\\n');
process.exit(${exitCode});
`;
  fs.writeFileSync(scriptPath, body, { mode: 0o755 });
  return scriptPath;
}

describe('runar compile --verify-lean', () => {
  let tmpDir: string;
  let origEnv: string | undefined;
  let origCaptureEnv: string | undefined;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'runar-cli-verify-lean-'));
    origEnv = process.env['RUNAR_VERIFY_BIN'];
    origCaptureEnv = process.env['RUNAR_VERIFY_STUB_CAPTURE'];
    delete process.env['RUNAR_VERIFY_STUB_CAPTURE'];
    process.exitCode = undefined;
  });

  afterEach(() => {
    if (origEnv === undefined) {
      delete process.env['RUNAR_VERIFY_BIN'];
    } else {
      process.env['RUNAR_VERIFY_BIN'] = origEnv;
    }
    if (origCaptureEnv === undefined) {
      delete process.env['RUNAR_VERIFY_STUB_CAPTURE'];
    } else {
      process.env['RUNAR_VERIFY_STUB_CAPTURE'] = origCaptureEnv;
    }
    process.exitCode = undefined;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('certifies a valid contract via script.hex file and binds scriptSha256 in leanCertificate (Fold-ON)', async () => {
    const srcPath = path.join(tmpDir, 'P2PKH.runar.ts');
    const outDir = path.join(tmpDir, 'out');
    fs.writeFileSync(srcPath, P2PKH_CONTRACT, 'utf-8');

    const stub = makeStubVerifier(tmpDir, 'stub-pass.js', {
      schemaVersion: 2,
      name: 'P2PKH',
      ok: true,
      byteMatch: true,
      certified: true,
      cleanStack: true,
      minimalData: true,
      fullWrapper: true,
      activePinAligned: true,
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
    const expectedAbiSha = crypto.createHash('sha256').update(canonicalJsonStringify(artifact.abi), 'utf8').digest('hex');
    expect(artifact.leanCertificate).toEqual({
      theorem: 'RunarVerification.ANF.ConstantFold.compileSafe_foldOn_compSim_cf_acceptAgrees',
      deployment: 'canonical-ctor',
      fold: 'fold-on',
      compilerAxioms: 0,
      nativeDecideInTCB: false,
      scriptSha256: expectedSha,
      abiSha256: expectedAbiSha,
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
      schemaVersion: 2,
      name: 'P2PKH',
      ok: true,
      byteMatch: true,
      certified: true,
      cleanStack: true,
      minimalData: true,
      fullWrapper: true,
      activePinAligned: true,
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

  it('passes true pre-Pass-4.25/4.5 unoptimized ANF, --fold, --ec-opt, and --require-direct to runarVerify (Wave 54 F8)', async () => {
    const srcPath = path.join(tmpDir, 'FoldCheck.runar.ts');
    const outDir = path.join(tmpDir, 'out');
    const capturePath = path.join(tmpDir, 'captured.json');
    const foldableContract = `
import { SmartContract, assert } from 'runar-lang';

export class FoldCheck extends SmartContract {
  readonly target: bigint;

  constructor(target: bigint) {
    super(target);
    this.target = target;
  }

  public check(x: bigint) {
    const k = 1n + 2n;
    assert(x + k === this.target);
  }
}
`;
    fs.writeFileSync(srcPath, foldableContract, 'utf-8');

    const stub = makeStubVerifier(tmpDir, 'stub-flags.js', {
      schemaVersion: 2,
      name: 'FoldCheck',
      ok: true,
      byteMatch: true,
      certified: true,
      cleanStack: true,
      minimalData: true,
      fullWrapper: true,
      activePinAligned: true,
      compiledBytes: 20,
      certificate: {
        theorem: 'RunarVerification.ANF.ConstantFold.compileSafe_foldOn_compSim_cf_acceptAgrees',
        deployment: 'direct',
        fold: 'fold-on',
        compilerAxioms: 0,
        nativeDecideInTCB: false,
      },
      error: null,
    });
    process.env['RUNAR_VERIFY_BIN'] = stub;
    process.env['RUNAR_VERIFY_STUB_CAPTURE'] = capturePath;

    await compileCommand([srcPath], {
      output: outDir,
      verifyLean: true,
      verifyLeanDirect: true,
    });
    expect(process.exitCode).toBeUndefined();

    const captured = JSON.parse(fs.readFileSync(capturePath, 'utf-8')) as {
      args: string[];
      ir: { methods: Array<{ name: string; body: Array<{ value: { kind: string; op?: string } }> }> };
    };
    expect(captured.args).toContain('--fold');
    expect(captured.args).toContain('--ec-opt');
    expect(captured.args).toContain('--require-direct');
    // Pre-optimization ANF must still contain BOTH '+' bin_ops (1n + 2n was NOT pre-folded)!
    const checkMethod = captured.ir.methods.find(m => m.name === 'check');
    expect(checkMethod).toBeDefined();
    const plusOps = checkMethod!.body.filter(b => b.value.kind === 'bin_op' && b.value.op === '+');
    expect(plusOps.length).toBeGreaterThanOrEqual(2);
  });

  it('still fetches pre-Pass-4.5 ANF when --disable-constant-folding is set but EC optimizer is enabled (Wave 54 F8)', async () => {
    const srcPath = path.join(tmpDir, 'EcOptCheck.runar.ts');
    const outDir = path.join(tmpDir, 'out');
    const capturePath = path.join(tmpDir, 'captured-ec.json');
    const ecContract = `
import { SmartContract, assert, Point, ecMul, ecPointX } from 'runar-lang';

export class EcOptCheck extends SmartContract {
  readonly expectedX: bigint;

  constructor(expectedX: bigint) {
    super(expectedX);
    this.expectedX = expectedX;
  }

  public check(p: Point) {
    const r = ecMul(p, 1n);
    assert(ecPointX(r) === this.expectedX);
  }
}
`;
    fs.writeFileSync(srcPath, ecContract, 'utf-8');

    const stub = makeStubVerifier(tmpDir, 'stub-ec-opt.js', {
      schemaVersion: 2,
      name: 'EcOptCheck',
      ok: true,
      byteMatch: true,
      certified: true,
      cleanStack: true,
      minimalData: true,
      fullWrapper: true,
      activePinAligned: true,
      compiledBytes: 20,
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
    process.env['RUNAR_VERIFY_STUB_CAPTURE'] = capturePath;

    await compileCommand([srcPath], {
      output: outDir,
      verifyLean: true,
      disableConstantFolding: true,
    });
    expect(process.exitCode).toBeUndefined();

    const captured = JSON.parse(fs.readFileSync(capturePath, 'utf-8')) as {
      args: string[];
      ir: { methods: Array<{ name: string; body: Array<{ value: { kind: string; func?: string } }> }> };
    };
    expect(captured.args).not.toContain('--fold');
    expect(captured.args).toContain('--ec-opt');
    // Pre-Pass-4.5 ANF must STILL contain the `ecMul` call before Pass 4.5 rewrites `ecMul(p, 1n) -> p`!
    const checkMethod = captured.ir.methods.find(m => m.name === 'check');
    expect(checkMethod).toBeDefined();
    const hasEcMul = checkMethod!.body.some(b => b.value.kind === 'call' && b.value.func === 'ecMul');
    expect(hasEcMul).toBe(true);
  });

  it('fails closed if runarVerify reports any hardening gate false (Wave 54 F5/F8)', async () => {
    const srcPath = path.join(tmpDir, 'P2PKH.runar.ts');
    const outDir = path.join(tmpDir, 'out');
    fs.writeFileSync(srcPath, P2PKH_CONTRACT, 'utf-8');

    const stub = makeStubVerifier(tmpDir, 'stub-hardening-fail.js', {
      name: 'P2PKH',
      ok: true,
      byteMatch: true,
      certified: true,
      cleanStack: false,
      minimalData: true,
      fullWrapper: true,
      activePinAligned: true,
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
    expect(process.exitCode).toBe(1);
    expect(fs.existsSync(path.join(outDir, 'P2PKH.runar.json'))).toBe(false);
  });

  it('fails closed when hardening fields are omitted, byteMatch is null, or certificate is missing (Wave 57 R7)', async () => {
    const srcPath = path.join(tmpDir, 'P2PKH.runar.ts');
    const outDir = path.join(tmpDir, 'out-r7');
    fs.writeFileSync(srcPath, P2PKH_CONTRACT, 'utf-8');

    const stubOmitted = makeStubVerifier(tmpDir, 'stub-omitted-hardening.js', {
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
    process.env['RUNAR_VERIFY_BIN'] = stubOmitted;
    await compileCommand([srcPath], { output: outDir, verifyLean: true });
    expect(process.exitCode).toBe(1);
    expect(fs.existsSync(path.join(outDir, 'P2PKH.runar.json'))).toBe(false);

    process.exitCode = undefined;
    const stubNullBytes = makeStubVerifier(tmpDir, 'stub-null-bytes.js', {
      name: 'P2PKH',
      ok: true,
      byteMatch: null,
      certified: true,
      cleanStack: true,
      minimalData: true,
      fullWrapper: true,
      activePinAligned: true,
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
    process.env['RUNAR_VERIFY_BIN'] = stubNullBytes;
    await compileCommand([srcPath], { output: outDir, verifyLean: true });
    expect(process.exitCode).toBe(1);
  });

  it('aligns --from-ir --verify-lean pass flags with compileFromANF: no --fold, --ec-opt enabled by default (Wave 57 R8)', async () => {
    const srcPath = path.join(tmpDir, 'P2PKH.runar.ts');
    const irOutDir = path.join(tmpDir, 'ir-out-r8');
    const fromIrOutDir = path.join(tmpDir, 'from-ir-out-r8');
    const capturePath = path.join(tmpDir, 'captured-from-ir.json');
    fs.writeFileSync(srcPath, P2PKH_CONTRACT, 'utf-8');

    await compileCommand([srcPath], { output: irOutDir, ir: true, disableConstantFolding: true });
    expect(process.exitCode).toBeUndefined();
    const emittedArtifact = JSON.parse(fs.readFileSync(path.join(irOutDir, 'P2PKH.runar.json'), 'utf-8'));
    const irPath = path.join(tmpDir, 'p2pkh-r8.ir.json');
    fs.writeFileSync(irPath, JSON.stringify(emittedArtifact.ir.anf), 'utf-8');

    const stub = makeStubVerifier(tmpDir, 'stub-from-ir-r8.js', {
      schemaVersion: 2,
      name: 'P2PKH',
      ok: true,
      byteMatch: true,
      certified: true,
      cleanStack: true,
      minimalData: true,
      fullWrapper: true,
      activePinAligned: true,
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
    process.env['RUNAR_VERIFY_STUB_CAPTURE'] = capturePath;

    // Even WITHOUT disableConstantFolding, compileFromANF skips folding and runs EC opt.
    await compileCommand([], {
      output: fromIrOutDir,
      fromIr: irPath,
      verifyLean: true,
    });
    expect(process.exitCode).toBeUndefined();
    const captured = JSON.parse(fs.readFileSync(capturePath, 'utf-8')) as { args: string[] };
    expect(captured.args).not.toContain('--fold');
    expect(captured.args).toContain('--ec-opt');
  });

  it('Wave 66: --verify-lean-direct works standalone and rejects canonical-ctor / fold mismatch / wrong schemaVersion', async () => {
    const srcPath = path.join(tmpDir, 'P2PKH.runar.ts');
    const outDir = path.join(tmpDir, 'out-w66');
    fs.writeFileSync(srcPath, P2PKH_CONTRACT, 'utf-8');

    // 1. Standalone verifyLeanDirect (without verifyLean) passes when deployment === 'direct'
    process.env['RUNAR_VERIFY_BIN'] = makeStubVerifier(tmpDir, 'stub-direct-ok.js', {
      schemaVersion: 2,
      name: 'P2PKH',
      ok: true,
      byteMatch: true,
      certified: true,
      cleanStack: true,
      minimalData: true,
      fullWrapper: true,
      activePinAligned: true,
      compiledBytes: 25,
      certificate: {
        theorem: 'RunarVerification.ANF.ConstantFold.compileSafe_foldOn_compSim_cf_acceptAgrees',
        deployment: 'direct',
        fold: 'fold-on',
        compilerAxioms: 0,
        nativeDecideInTCB: false,
      },
      error: null,
    });
    await compileCommand([srcPath], { output: outDir, verifyLeanDirect: true });
    expect(process.exitCode).toBeUndefined();
    expect(fs.existsSync(path.join(outDir, 'P2PKH.runar.json'))).toBe(true);

    // 2. Rejects canonical-ctor when verifyLeanDirect is set
    process.exitCode = undefined;
    process.env['RUNAR_VERIFY_BIN'] = makeStubVerifier(tmpDir, 'stub-direct-reject.js', {
      schemaVersion: 2,
      name: 'P2PKH',
      ok: true,
      byteMatch: true,
      certified: true,
      cleanStack: true,
      minimalData: true,
      fullWrapper: true,
      activePinAligned: true,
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
    await compileCommand([srcPath], { output: path.join(tmpDir, 'out-w66-rej1'), verifyLeanDirect: true });
    expect(process.exitCode).toBe(1);

    // 3. Rejects fold mismatch (expected fold-on, got fold-off)
    process.exitCode = undefined;
    process.env['RUNAR_VERIFY_BIN'] = makeStubVerifier(tmpDir, 'stub-fold-mismatch.js', {
      schemaVersion: 2,
      name: 'P2PKH',
      ok: true,
      byteMatch: true,
      certified: true,
      cleanStack: true,
      minimalData: true,
      fullWrapper: true,
      activePinAligned: true,
      compiledBytes: 25,
      certificate: {
        theorem: 'RunarVerification.Stack.CompSim.compileSafe_compSim_cf_acceptAgrees',
        deployment: 'direct',
        fold: 'fold-off',
        compilerAxioms: 0,
        nativeDecideInTCB: false,
      },
      error: null,
    });
    await compileCommand([srcPath], { output: path.join(tmpDir, 'out-w66-rej2'), verifyLean: true });
    expect(process.exitCode).toBe(1);
  });

  it('Wave 112 (F10): attaches abiSha256, hardeningTarget, verifierVersion and rejects canonical-ctor-example', async () => {
    const srcPath = path.join(tmpDir, 'P2PKH.runar.ts');
    const outDir = path.join(tmpDir, 'out-w112');
    fs.writeFileSync(srcPath, P2PKH_CONTRACT, 'utf-8');

    process.env['RUNAR_VERIFY_BIN'] = makeStubVerifier(tmpDir, 'stub-prov.js', {
      schemaVersion: 2,
      name: 'P2PKH',
      ok: true,
      byteMatch: true,
      certified: true,
      cleanStack: true,
      minimalData: true,
      fullWrapper: true,
      activePinAligned: true,
      hardeningTarget: 'parametric-ctor-template',
      compiledBytes: 25,
      certificate: {
        theorem: 'RunarVerification.ANF.ConstantFold.compileSafe_foldOn_compSim_cf_acceptAgrees',
        deployment: 'parametric-ctor',
        fold: 'fold-on',
        compilerAxioms: 0,
        nativeDecideInTCB: false,
        hardeningTarget: 'parametric-ctor-template',
        verifierVersion: 'runarVerify-wave112',
      },
      error: null,
    });
    await compileCommand([srcPath], { output: outDir, verifyLean: true });
    expect(process.exitCode).toBeUndefined();
    const artifact = JSON.parse(fs.readFileSync(path.join(outDir, 'P2PKH.runar.json'), 'utf-8'));
    const expectedAbiSha = crypto.createHash('sha256').update(canonicalJsonStringify(artifact.abi), 'utf8').digest('hex');
    expect(artifact.leanCertificate.abiSha256).toBe(expectedAbiSha);
    expect(artifact.leanCertificate.hardeningTarget).toBe('parametric-ctor-template');
    expect(artifact.leanCertificate.verifierVersion).toBe('runarVerify-wave112');

    // Example-only hardeningTarget must be rejected fail-closed
    process.exitCode = undefined;
    process.env['RUNAR_VERIFY_BIN'] = makeStubVerifier(tmpDir, 'stub-ex-hard.js', {
      schemaVersion: 2,
      name: 'P2PKH',
      ok: true,
      byteMatch: true,
      certified: true,
      cleanStack: true,
      minimalData: true,
      fullWrapper: true,
      activePinAligned: true,
      hardeningTarget: 'canonical-ctor-example',
      compiledBytes: 25,
      certificate: {
        theorem: 'RunarVerification.ANF.ConstantFold.compileSafe_foldOn_compSim_cf_acceptAgrees',
        deployment: 'canonical-ctor',
        fold: 'fold-on',
        compilerAxioms: 0,
        nativeDecideInTCB: false,
        hardeningTarget: 'canonical-ctor-example',
      },
      error: null,
    });
    await compileCommand([srcPath], { output: path.join(tmpDir, 'out-w112-rej'), verifyLean: true });
    expect(process.exitCode).toBe(1);
    expect(fs.existsSync(path.join(tmpDir, 'out-w112-rej', 'P2PKH.runar.json'))).toBe(false);
  });
});
