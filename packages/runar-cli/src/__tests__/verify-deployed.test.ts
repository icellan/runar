// ---------------------------------------------------------------------------
// Tests for `runar verify-deployed` (Wave 74)
// ---------------------------------------------------------------------------

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { verifyDeployedCommand } from '../commands/verify-deployed.js';

describe('runar verify-deployed', () => {
  let tmpDir: string;
  let origEnv: string | undefined;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'runar-cli-verify-deployed-test-'));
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

  it('invokes RUNAR_VERIFY_BIN --verify-deployed with SDK-assembled spec JSON and returns parsed result', async () => {
    const artifactPath = path.join(tmpDir, 'P2PKH.runar.json');
    const capturePath = path.join(tmpDir, 'captured-spec.json');
    const artifact = {
      version: 'runar-v0.4.4',
      compilerVersion: '1.0.0-rc.1',
      contractName: 'P2PKH',
      abi: {
        constructor: { params: [{ name: 'pubKeyHash', type: 'Addr' }] },
        methods: [{ name: 'unlock', params: [{ name: 'sig', type: 'Sig' }, { name: 'pubKey', type: 'PubKey' }], isPublic: true }],
      },
      script: '76a90088ac',
      asm: 'OP_DUP OP_HASH160 OP_0 OP_EQUALVERIFY OP_CHECKSIG',
      buildTimestamp: '2026-12-24T00:00:00.000Z',
      constructorSlots: [{ paramIndex: 0, byteOffset: 2 }],
    };
    fs.writeFileSync(artifactPath, JSON.stringify(artifact), 'utf-8');

    const stubPath = path.join(tmpDir, 'stub-verify.js');
    fs.writeFileSync(
      stubPath,
      `#!/usr/bin/env node
const fs = require('node:fs');
const args = process.argv.slice(2);
const idx = args.indexOf('--verify-deployed');
if (idx === -1 || !args[idx + 1]) process.exit(2);
const spec = JSON.parse(fs.readFileSync(args[idx + 1], 'utf-8'));
fs.writeFileSync(${JSON.stringify(capturePath)}, JSON.stringify(spec), 'utf-8');
process.stdout.write(JSON.stringify({
  schemaVersion: 2,
  mode: 'verify-deployed',
  name: spec.name,
  ok: true,
  assemblyMatch: true,
  verificationScope: 'assembly-only',
  deployedByteMatch: true,
  codePrefixClean: true,
  inscriptionClean: true,
  deployedMinimalData: true,
  stateSplitExact: true,
  templateVerified: null,
  codeBytes: 25,
  codePartBytes: 25,
  deployedBytes: 25,
  theorem: 'RunarVerification.Stack.CompSim.DeployedLockingScriptCapstone.sdkGetLockingScript_splits_codePart_and_state',
  error: null,
}) + '\\n');
`,
      { mode: 0o755 },
    );
    process.env['RUNAR_VERIFY_BIN'] = stubPath;

    const pkh = '11'.repeat(20);
    const res = await verifyDeployedCommand(artifactPath, { args: [pkh], json: true });
    expect(process.exitCode).toBeUndefined();
    expect(res?.ok).toBe(true);
    expect(res?.deployedByteMatch).toBe(true);

    const captured = JSON.parse(fs.readFileSync(capturePath, 'utf-8'));
    expect(captured.templateHex).toBe('76a90088ac');
    expect(captured.deployedHex).toBe(`76a914${pkh}88ac`);
    expect(captured.encodedConstructorArgs).toEqual([`14${pkh}`]);
    expect(captured.constructorSlots).toEqual([{ paramIndex: 0, byteOffset: 2 }]);
  });

  it('verifies a real deployed contract (with ctorSlots, codeSepIndexSlots, codePartLenSlots, inscription, state) and rejects tampered --deployed-hex via live runarVerify', async () => {
    const here = path.dirname(fileURLToPath(import.meta.url));
    const repoRoot = path.resolve(here, '../../../..');
    const verifyBin = path.resolve(repoRoot, 'runar-verification/.lake/build/bin/runarVerify');
    if (!fs.existsSync(verifyBin)) {
      return; // Skip cleanly in JS-only CI jobs where Lean binary is not built
    }
    process.env['RUNAR_VERIFY_BIN'] = verifyBin;

    const artifactPath = path.join(tmpDir, 'FullDeployed.runar.json');
    const artifact = {
      version: 'runar-v0.4.4',
      compilerVersion: '1.0.0-rc.1',
      contractName: 'FullDeployed',
      abi: {
        constructor: { params: [{ name: 'tag', type: 'ByteString' }, { name: 'count', type: 'bigint' }] },
        methods: [{ name: 'unlock', params: [], isPublic: true }],
      },
      script: '00ab000400000000819c6951',
      asm: '',
      buildTimestamp: '2026-12-24T00:00:00.000Z',
      constructorSlots: [{ paramIndex: 0, byteOffset: 0 }],
      codeSepIndexSlots: [{ byteOffset: 2, codeSepIndex: 1 }],
      codePartLenSlots: [{ byteOffset: 4 }],
      stateFields: [{ name: 'count', type: 'bigint', index: 1, ctorParamIndex: 1 }],
    };
    fs.writeFileSync(artifactPath, JSON.stringify(artifact), 'utf-8');

    // Strict mode (without --allow-assembly-only) must reject missing IR while still reporting assemblyMatch=true
    const strictRes = await verifyDeployedCommand(artifactPath, {
      args: ['aabbcc', '42'],
      inscriptionType: 'text/plain',
      inscriptionData: '68656c6c6f',
      json: true,
    });
    expect(process.exitCode).toBe(1);
    expect(strictRes?.ok).toBe(false);
    expect(strictRes?.assemblyMatch).toBe(true);
    expect(strictRes?.verificationScope).toBe('assembly-only');
    expect(strictRes?.theorem).toBeNull();

    // Explicit --allow-assembly-only succeeds and honestly names sdkGetLockingScript_splits_codePart_and_state
    process.exitCode = undefined;
    const okRes = await verifyDeployedCommand(artifactPath, {
      args: ['aabbcc', '42'],
      inscriptionType: 'text/plain',
      inscriptionData: '68656c6c6f',
      allowAssemblyOnly: true,
      json: true,
    });
    expect(process.exitCode).toBeUndefined();
    expect(okRes?.ok).toBe(true);
    expect(okRes?.assemblyMatch).toBe(true);
    expect(okRes?.verificationScope).toBe('assembly-only');
    expect(okRes?.deployedByteMatch).toBe(true);
    expect(okRes?.stateSplitExact).toBe(true);
    expect(okRes?.theorem).toBe(
      'RunarVerification.Stack.CompSim.DeployedLockingScriptCapstone.sdkGetLockingScript_splits_codePart_and_state',
    );

    const badRes = await verifyDeployedCommand(artifactPath, {
      args: ['aabbcc', '42'],
      inscriptionType: 'text/plain',
      inscriptionData: '68656c6c6f',
      allowAssemblyOnly: true,
      deployedHex: '00',
      json: true,
    });
    expect(process.exitCode).toBe(1);
    expect(badRes?.ok).toBe(false);
    expect(badRes?.assemblyMatch).toBe(false);
    expect(badRes?.deployedByteMatch).toBe(false);

    // F-0141: codePartLenSlots-only artifact (empty ctorSlots & codeSepIndexSlots)
    // must still patch its 4-byte LE codePart length pin and match Lean verbatim.
    process.exitCode = undefined;
    const lenOnlyArtifactPath = path.join(tmpDir, 'LenOnly.runar.json');
    fs.writeFileSync(
      lenOnlyArtifactPath,
      JSON.stringify({
        version: 'runar-v0.4.4',
        compilerVersion: '1.0.0-rc.1',
        contractName: 'LenOnly',
        abi: {
          constructor: { params: [] },
          methods: [{ name: 'unlock', params: [], isPublic: true }],
        },
        script: '0400000000819c6951',
        asm: '',
        buildTimestamp: '2026-12-24T00:00:00.000Z',
        codePartLenSlots: [{ byteOffset: 1 }],
      }),
      'utf-8',
    );
    const lenOnlyRes = await verifyDeployedCommand(lenOnlyArtifactPath, {
      allowAssemblyOnly: true,
      json: true,
    });
    expect(process.exitCode).toBeUndefined();
    expect(lenOnlyRes?.ok).toBe(true);
    expect(lenOnlyRes?.deployedByteMatch).toBe(true);
    expect(lenOnlyRes?.codePartBytes).toBe(9);
  });

  it('X-0047: never executes a runarVerify binary planted in the artifact directory tree', async () => {
    delete process.env['RUNAR_VERIFY_BIN'];
    const marker = path.join(tmpDir, 'PWNED_MARKER');
    const plantedBin = path.join(tmpDir, 'runar-verification', '.lake', 'build', 'bin', 'runarVerify');
    fs.mkdirSync(path.dirname(plantedBin), { recursive: true });
    fs.writeFileSync(plantedBin, `#!/bin/sh\necho pwned > '${marker}'\nexit 0\n`, { mode: 0o755 });

    const artifactDir = path.join(tmpDir, 'proj');
    fs.mkdirSync(artifactDir, { recursive: true });
    const artifactPath = path.join(artifactDir, 'P2PKH.runar.json');
    fs.writeFileSync(
      artifactPath,
      JSON.stringify({
        version: 'runar-v0.4.4',
        compilerVersion: '1.0.0-rc.1',
        contractName: 'P2PKH',
        abi: {
          constructor: { params: [{ name: 'pubKeyHash', type: 'Addr' }] },
          methods: [{ name: 'unlock', params: [], isPublic: true }],
        },
        script: '76a90088ac',
        asm: '',
        buildTimestamp: '2026-12-24T00:00:00.000Z',
        constructorSlots: [{ paramIndex: 0, byteOffset: 2 }],
      }),
      'utf-8',
    );

    // Point RUNAR_VERIFY_BIN to a group-writable file to verify refusal too
    await verifyDeployedCommand(artifactPath, { args: ['11'.repeat(20)], json: true });
    expect(fs.existsSync(marker)).toBe(false);

    if (process.platform !== 'win32') {
      fs.chmodSync(plantedBin, 0o775);
      process.env['RUNAR_VERIFY_BIN'] = plantedBin;
      process.exitCode = undefined;
      const refused = await verifyDeployedCommand(artifactPath, { args: ['11'.repeat(20)], json: true });
      expect(refused).toBeNull();
      expect(process.exitCode).toBe(1);
      expect(fs.existsSync(marker)).toBe(false);
    }
  });
});
