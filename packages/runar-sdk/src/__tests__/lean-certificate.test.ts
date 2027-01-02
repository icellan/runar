import { describe, it, expect, vi } from 'vitest';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { execFileSync, spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { LeanCertificate, RunarArtifact } from 'runar-ir-schema';
import { RunarContract } from '../contract.js';
import {
  assertValidLeanCertificate,
  computeArtifactAbiSha256,
  computeArtifactScriptSha256,
  createVerifiedContract,
  deployVerifiedContract,
  verifyContractInstance,
  verifyDeployedLockingScript,
  verifyLeanCertificate,
  buildLeanDeployedVerifySpec,
} from '../lean-certificate.js';

function makeCertifiedArtifact(overrides: Partial<LeanCertificate> = {}): Pick<RunarArtifact, 'script' | 'leanCertificate'> {
  // Canonical P2PKH locking script hex: OP_DUP OP_HASH160 <20-byte placeholder> OP_EQUALVERIFY OP_CHECKSIG
  const script = '76a90088ac';
  const scriptSha256 = computeArtifactScriptSha256(script);
  return {
    script,
    leanCertificate: {
      theorem: 'RunarVerification.Stack.CompSim.EndToEnd.compileSafe_compSim_cf_acceptAgrees',
      deployment: 'direct',
      fold: 'fold-on',
      compilerAxioms: 0,
      nativeDecideInTCB: false,
      scriptSha256,
      ...overrides,
    },
  };
}

describe('verifyLeanCertificate / assertValidLeanCertificate', () => {
  it('accepts a well-formed zero-axiom, zero-native_decide certificate matching artifact.script', () => {
    const artifact = makeCertifiedArtifact();
    const res = verifyLeanCertificate(artifact);
    expect(res.valid).toBe(true);
    expect(res.reasons).toEqual([]);
    expect(res.computedScriptSha256).toBe(artifact.leanCertificate!.scriptSha256);

    const cert = assertValidLeanCertificate(artifact, { expectedFold: 'fold-on' });
    expect(cert.theorem).toContain('RunarVerification.');
  });

  it('accepts fold-off + canonical-ctor deployment certificates', () => {
    const artifact = makeCertifiedArtifact({
      deployment: 'canonical-ctor',
      fold: 'fold-off',
    });
    expect(verifyLeanCertificate(artifact, { expectedFold: 'fold-off' }).valid).toBe(true);
  });

  it('rejects artifacts with missing leanCertificate', () => {
    const res = verifyLeanCertificate({ script: '51' });
    expect(res.valid).toBe(false);
    expect(res.reasons[0]).toMatch(/missing/i);
    expect(() => assertValidLeanCertificate({ script: '51' })).toThrow(/Invalid Lean 4 certificate/);
  });

  it('rejects tampered artifact.script (SHA-256 mismatch)', () => {
    const artifact = makeCertifiedArtifact();
    const tampered = { ...artifact, script: '76a95188ac' };
    const res = verifyLeanCertificate(tampered);
    expect(res.valid).toBe(false);
    expect(res.reasons.some((r) => r.includes('scriptSha256 mismatch'))).toBe(true);
    expect(() => assertValidLeanCertificate(tampered)).toThrow(/scriptSha256 mismatch/);
  });

  it('rejects missing scriptSha256 by default, but allows it when requireScriptSha256=false', () => {
    const artifact = makeCertifiedArtifact({ scriptSha256: undefined });
    expect(verifyLeanCertificate(artifact).valid).toBe(false);
    expect(verifyLeanCertificate(artifact, { requireScriptSha256: false }).valid).toBe(true);
  });

  it('rejects nonzero compilerAxioms and nativeDecideInTCB=true', () => {
    const artifact = makeCertifiedArtifact({
      compilerAxioms: 1,
      nativeDecideInTCB: true,
    });
    const res = verifyLeanCertificate(artifact);
    expect(res.valid).toBe(false);
    expect(res.reasons.some((r) => r.includes('compilerAxioms must be 0'))).toBe(true);
    expect(res.reasons.some((r) => r.includes('nativeDecideInTCB must be false'))).toBe(true);
  });

  it('rejects non-RunarVerification theorem names and invalid deployment/fold values', () => {
    const artifact = makeCertifiedArtifact({
      theorem: 'Fake.Theorem',
      deployment: 'unknown',
      fold: 'fold-maybe',
    });
    const res = verifyLeanCertificate(artifact);
    expect(res.valid).toBe(false);
    expect(res.reasons.some((r) => r.includes('must start with "RunarVerification."'))).toBe(true);
    expect(res.reasons.some((r) => r.includes('deployment'))).toBe(true);
    expect(res.reasons.some((r) => r.includes('fold'))).toBe(true);
  });

  it('rejects expectedFold mismatch', () => {
    const artifact = makeCertifiedArtifact({ fold: 'fold-off' });
    const res = verifyLeanCertificate(artifact, { expectedFold: 'fold-on' });
    expect(res.valid).toBe(false);
    expect(res.reasons.some((r) => r.includes('expected "fold-on"'))).toBe(true);
  });
});

function makeFullCertifiedArtifact(overrides: Partial<LeanCertificate> = {}): RunarArtifact {
  const base = makeCertifiedArtifact(overrides);
  return {
    version: 'runar-v0.4.4',
    compilerVersion: '1.0.0-rc.1',
    contractName: 'P2PKH',
    abi: {
      constructor: { params: [] },
      methods: [{ name: 'unlock', params: [], isPublic: true }],
    },
    script: base.script,
    asm: 'OP_DUP OP_HASH160 OP_0 OP_EQUALVERIFY OP_CHECKSIG',
    buildTimestamp: '2026-12-18T00:00:00.000Z',
    leanCertificate: base.leanCertificate,
  };
}

describe('createVerifiedContract / deployVerifiedContract', () => {
  it('instantiates RunarContract when leanCertificate is valid', () => {
    const artifact = makeFullCertifiedArtifact();
    const contract = createVerifiedContract(artifact, []);
    expect(contract.getLockingScript()).toBe(artifact.script);
  });

  it('refuses to instantiate RunarContract when certificate is tampered or missing', () => {
    const tampered = { ...makeFullCertifiedArtifact(), script: '51' };
    expect(() => createVerifiedContract(tampered, [])).toThrow(/scriptSha256 mismatch/);

    const uncertified = makeFullCertifiedArtifact();
    delete uncertified.leanCertificate;
    expect(() => createVerifiedContract(uncertified, [])).toThrow(/missing/);
  });

  it('deployVerifiedContract rejects tampered artifact BEFORE calling provider or signer', async () => {
    const tampered = { ...makeFullCertifiedArtifact(), script: '51' };
    const getAddress = vi.fn();
    const getFeeRate = vi.fn();
    const getUtxos = vi.fn();
    const fakeProvider = { getFeeRate, getUtxos } as never;
    const fakeSigner = { getAddress } as never;

    await expect(
      deployVerifiedContract(tampered, [], fakeProvider, fakeSigner, { satoshis: 1000 }),
    ).rejects.toThrow(/scriptSha256 mismatch/);

    expect(getAddress).not.toHaveBeenCalled();
    expect(getFeeRate).not.toHaveBeenCalled();
    expect(getUtxos).not.toHaveBeenCalled();
  });

  it('Wave 54 (F1/D4): distinguishes direct exact-locking-script coverage from template canonical-ctor & post-splice deployments', async () => {
    // 1. Direct artifact with zero constructor slots: exactLockingScriptCovered === true
    const directArtifact = makeFullCertifiedArtifact({ deployment: 'direct' });
    const directRes = verifyDeployedLockingScript(directArtifact, [], {
      requireExactLockingScript: true,
    });
    expect(directRes.valid).toBe(true);
    expect(directRes.scope).toBe('direct');
    expect(directRes.templateMatched).toBe(true);
    expect(directRes.exactLockingScriptCovered).toBe(true);
    expect(directRes.finalLockingScript).toBe(directArtifact.script);

    // 2. Template canonical-ctor certificate: rejected when requireDirect or requireExactLockingScript is true
    const canonArtifact = makeFullCertifiedArtifact({ deployment: 'canonical-ctor' });
    expect(verifyLeanCertificate(canonArtifact).scope).toBe('template');
    expect(verifyLeanCertificate(canonArtifact, { requireDirect: true }).valid).toBe(false);
    expect(() =>
      createVerifiedContract(canonArtifact, [], { requireExactLockingScript: true }),
    ).toThrow(/canonical-ctor/);

    // 3. Direct template with constructor slot spliced at deploy time: finalLockingScript != artifact.script
    const splicedArtifact: RunarArtifact = {
      ...makeFullCertifiedArtifact({ deployment: 'direct' }),
      abi: {
        constructor: { params: [{ name: 'pubKeyHash', type: 'Addr' }] },
        methods: [{ name: 'unlock', params: [], isPublic: true }],
      },
      constructorSlots: [{ paramIndex: 0, byteOffset: 2 }],
    };
    const pkh = '11'.repeat(20);
    const splicedRes = verifyDeployedLockingScript(splicedArtifact, [pkh]);
    expect(splicedRes.valid).toBe(true);
    expect(splicedRes.templateMatched).toBe(true);
    expect(splicedRes.exactLockingScriptCovered).toBe(false);
    expect(splicedRes.finalLockingScript).toBe(`76a914${pkh}88ac`);

    // Fail-closed under requireExactLockingScript: true
    const strictSplicedRes = verifyDeployedLockingScript(splicedArtifact, [pkh], {
      requireExactLockingScript: true,
    });
    expect(strictSplicedRes.valid).toBe(false);
    expect(strictSplicedRes.reasons.some((r) => r.includes('differs from certified template'))).toBe(true);
    expect(() =>
      createVerifiedContract(splicedArtifact, [pkh], { requireExactLockingScript: true }),
    ).toThrow(/differs from certified template/);
  });

  it('Wave 60 (R6): classifies coverageLevel explicitly (deployed-exact, direct-stateful-prefix, direct-stateless, template) and catches post-construction inscription mutation', () => {
    // 1. Stateless exact match -> deployed-exact
    const directArtifact = makeFullCertifiedArtifact({ deployment: 'direct' });
    const exactRes = verifyDeployedLockingScript(directArtifact, []);
    expect(exactRes.coverageLevel).toBe('deployed-exact');

    // 2. Stateful direct contract with OP_RETURN <state> suffix -> direct-stateful-prefix
    const statefulArtifact: RunarArtifact = {
      ...makeFullCertifiedArtifact({ deployment: 'direct' }),
      abi: {
        constructor: { params: [{ name: 'count', type: 'bigint' }] },
        methods: [{ name: 'increment', params: [], isPublic: true }],
      },
      stateFields: [{ name: 'count', type: 'bigint', index: 0, ctorParamIndex: 0 }],
    };
    const sfRes = verifyDeployedLockingScript(statefulArtifact, [42n]);
    expect(sfRes.valid).toBe(true);
    expect(sfRes.coverageLevel).toBe('direct-stateful-prefix');
    expect(sfRes.exactLockingScriptCovered).toBe(false);
    expect(sfRes.finalLockingScript?.startsWith(`${statefulArtifact.script}6a`)).toBe(true);

    // Fails strict exact unless allowStatefulOpReturnSuffix is explicitly opted in
    expect(
      verifyDeployedLockingScript(statefulArtifact, [42n], {
        requireExactLockingScript: true,
      }).valid,
    ).toBe(false);
    expect(
      verifyDeployedLockingScript(statefulArtifact, [42n], {
        requireExactLockingScript: true,
        allowStatefulOpReturnSuffix: true,
      }).valid,
    ).toBe(true);

    // 3. Post-construction inscription mutation caught by verifyContractInstance
    const contract = createVerifiedContract(statefulArtifact, [42n], {
      requireExactLockingScript: true,
      allowStatefulOpReturnSuffix: true,
    });
    expect(verifyContractInstance(contract, {
      requireExactLockingScript: true,
      allowStatefulOpReturnSuffix: true,
    }).valid).toBe(true);
    contract.withInscription({ contentType: 'text/plain', data: '68656c6c6f' });
    const mutatedRes = verifyContractInstance(contract, {
      requireExactLockingScript: true,
      allowStatefulOpReturnSuffix: true,
    });
    expect(mutatedRes.valid).toBe(false);
    expect(mutatedRes.coverageLevel).toBe('direct-modified');
  });

  it('Wave 62: matches all shared cross-SDK lean-certificate conformance vectors', () => {
    const here = dirname(fileURLToPath(import.meta.url));
    const vectorsPath = resolve(here, '../../../../conformance/lean-certificate-vectors.json');
    const data = JSON.parse(readFileSync(vectorsPath, 'utf8')) as {
      vectors: Array<{
        name: string;
        artifact: Pick<RunarArtifact, 'script' | 'leanCertificate'>;
        options?: {
          expectedFold?: 'fold-on' | 'fold-off';
          requireScriptSha256?: boolean;
          requireDirect?: boolean;
        };
        expectValid: boolean;
        expectScope?: string;
        expectReasonSubstr?: string;
      }>;
    };
    expect(data.vectors.length).toBeGreaterThanOrEqual(12);
    for (const v of data.vectors) {
      const res = verifyLeanCertificate(v.artifact, v.options ?? {});
      expect(res.valid, `vector ${v.name}: reasons=${JSON.stringify(res.reasons)}`).toBe(v.expectValid);
      if (v.expectScope) {
        expect(res.scope, `vector ${v.name} scope`).toBe(v.expectScope);
      }
      if (v.expectReasonSubstr) {
        expect(
          res.reasons.some((r) => r.includes(v.expectReasonSubstr!)),
          `vector ${v.name}: expected reason containing ${JSON.stringify(v.expectReasonSubstr)}, got ${JSON.stringify(res.reasons)}`,
        ).toBe(true);
      }
    }
  });

  it('Wave 72B: live RunarContract.getLockingScript() matches Lean runarVerify --verify-deployed byte-for-byte (with ctorSlots, codeSepIndexSlots, codePartLenSlots, inscription, state, and template IR)', () => {
    const here = dirname(fileURLToPath(import.meta.url));
    const repoRoot = resolve(here, '../../../..');
    const verifyBin = resolve(repoRoot, 'runar-verification/.lake/build/bin/runarVerify');
    if (!existsSync(verifyBin)) {
      if (process.env.RUNAR_REQUIRE_LEAN_VERIFY === '1') {
        expect(
          existsSync(verifyBin),
          `RUNAR_REQUIRE_LEAN_VERIFY=1 is set, but Lean verifier binary is missing at ${verifyBin}`,
        ).toBe(true);
      }
      return; // Skip cleanly in JS-only CI jobs where Lean binary is not built
    }

    const tmpDir = mkdtempSync(join(tmpdir(), 'runar-verify-deployed-'));
    try {
      // Case 1: Full SDK pipeline (constructorSlots + codeSepIndexSlots + codePartLenSlots + 1sat inscription + state tail)
      const fullArtifact: RunarArtifact = {
        ...makeFullCertifiedArtifact({ deployment: 'direct' }),
        script: '00ab000400000000819c6951',
        abi: {
          constructor: { params: [{ name: 'tag', type: 'ByteString' }, { name: 'count', type: 'bigint' }] },
          methods: [{ name: 'unlock', params: [], isPublic: true }],
        },
        constructorSlots: [{ paramIndex: 0, byteOffset: 0 }],
        codeSepIndexSlots: [{ byteOffset: 2, codeSepIndex: 1 }],
        codePartLenSlots: [{ byteOffset: 4 }],
        stateFields: [{ name: 'count', type: 'bigint', index: 1, ctorParamIndex: 1 }],
      };
      const contract = new RunarContract(fullArtifact, ['aabbcc', 42n]);
      contract.withInscription({ contentType: 'text/plain', data: '68656c6c6f' });
      const deployedHex = contract.getLockingScript();
      const codePartHex = contract.getCodePartHex();
      expect(deployedHex.startsWith(`${codePartHex}6a`)).toBe(true);
      const stateHex = deployedHex.slice(codePartHex.length + 2);

      const specPath = join(tmpDir, 'deployed-full.json');
      const spec = buildLeanDeployedVerifySpec(contract, ['aabbcc', 42n], { name: 'sdk-full-deployed' });
      expect(spec.stateHex).toBe(stateHex);
      expect(spec.stateFields).toEqual([{ name: 'count', type: 'bigint', index: 1 }]);
      expect(spec.stateValues).toEqual({ count: '42' });
      expect(spec.encodedConstructorArgs[0]).toBe('03aabbcc');
      writeFileSync(specPath, JSON.stringify(spec), 'utf8');
      // Strict mode rejects missing IR while still reporting assemblyMatch=true
      const strictRun = spawnSync(verifyBin, ['--verify-deployed', specPath, '--json'], { encoding: 'utf8' });
      expect(strictRun.status).toBe(1);
      const strictRes = JSON.parse(strictRun.stdout);
      expect(strictRes.ok).toBe(false);
      expect(strictRes.assemblyMatch).toBe(true);
      expect(strictRes.verificationScope).toBe('assembly-only');
      expect(strictRes.theorem).toBeNull();

      // Explicit --allow-assembly-only succeeds and names the honest assembly-split theorem
      const out = execFileSync(verifyBin, ['--verify-deployed', specPath, '--allow-assembly-only', '--json'], { encoding: 'utf8' });
      const res = JSON.parse(out);
      expect(res.ok).toBe(true);
      expect(res.assemblyMatch).toBe(true);
      expect(res.verificationScope).toBe('assembly-only');
      expect(res.deployedByteMatch).toBe(true);
      expect(res.codePrefixClean).toBe(true);
      expect(res.inscriptionClean).toBe(true);
      expect(res.deployedMinimalData).toBe(true);
      expect(res.stateSplitExact).toBe(true);
      expect(res.theorem).toBe(
        'RunarVerification.Stack.CompSim.DeployedLockingScriptCapstone.sdkGetLockingScript_splits_codePart_and_state',
      );

      // Tampered deployed script must fail closed
      const tamperedSpecPath = join(tmpDir, 'deployed-tampered.json');
      const lastByte = parseInt(deployedHex.slice(-2), 16) ^ 0x01;
      const tamperedHex = deployedHex.slice(0, -2) + lastByte.toString(16).padStart(2, '0');
      writeFileSync(
        tamperedSpecPath,
        JSON.stringify({
          name: 'sdk-tampered',
          templateHex: fullArtifact.script,
          deployedHex: tamperedHex,
          constructorSlots: fullArtifact.constructorSlots,
          codeSepIndexSlots: fullArtifact.codeSepIndexSlots,
          codePartLenSlots: fullArtifact.codePartLenSlots,
          encodedConstructorArgs: ['03aabbcc'],
          inscription: { contentType: 'text/plain', dataHex: '68656c6c6f' },
          stateHex,
        }),
        'utf8',
      );
      const badRun = spawnSync(verifyBin, ['--verify-deployed', tamperedSpecPath, '--json'], { encoding: 'utf8' });
      expect(badRun.status).toBe(1);
      const badRes = JSON.parse(badRun.stdout);
      expect(badRes.ok).toBe(false);
      expect(badRes.deployedByteMatch).toBe(false);

      // Wave 85: tampered stateHex vs declared stateFields+stateValues must fail closed
      // even when deployedHex is modified consistently with the bogus stateHex.
      const badStateHex = '2b00000000000000'; // 43 instead of 42
      const badStateSpecPath = join(tmpDir, 'deployed-bad-state.json');
      writeFileSync(
        badStateSpecPath,
        JSON.stringify({
          ...spec,
          name: 'sdk-tampered-state-derivation',
          stateHex: badStateHex,
          deployedHex: `${codePartHex}6a${badStateHex}`,
        }),
        'utf8',
      );
      const badStateRun = spawnSync(
        verifyBin,
        ['--verify-deployed', badStateSpecPath, '--allow-assembly-only', '--json'],
        { encoding: 'utf8' },
      );
      expect(badStateRun.status).toBe(1);
      const badStateRes = JSON.parse(badStateRun.stdout);
      expect(badStateRes.ok).toBe(false);
      expect(badStateRes.error).toContain('stateHex mismatch against derived initial state');

      // Case 1b (F-0141): codePartLenSlots-only artifact (empty ctorSlots & codeSepIndexSlots)
      const lenOnlyArtifact: RunarArtifact = {
        ...makeFullCertifiedArtifact({ deployment: 'direct' }),
        script: '0400000000819c6951',
        abi: {
          constructor: { params: [] },
          methods: [{ name: 'unlock', params: [], isPublic: true }],
        },
        codePartLenSlots: [{ byteOffset: 1 }],
      };
      const lenOnlyContract = new RunarContract(lenOnlyArtifact, []);
      const lenOnlySpec = buildLeanDeployedVerifySpec(lenOnlyContract, [], { name: 'sdk-f0141-len-only' });
      expect(lenOnlySpec.deployedHex).toBe('0409000000819c6951');
      const lenOnlyPath = join(tmpDir, 'deployed-len-only.json');
      writeFileSync(lenOnlyPath, JSON.stringify(lenOnlySpec), 'utf8');
      const lenOnlyOut = execFileSync(verifyBin, ['--verify-deployed', lenOnlyPath, '--allow-assembly-only', '--json'], { encoding: 'utf8' });
      const lenOnlyRes = JSON.parse(lenOnlyOut);
      expect(lenOnlyRes.ok).toBe(true);
      expect(lenOnlyRes.deployedByteMatch).toBe(true);

      // Case 2: Real conformance P2PKH template IR + live constructor-spliced deployed script
      const p2pkhIr = JSON.parse(
        readFileSync(resolve(repoRoot, 'conformance/tests/basic-p2pkh/expected-ir.json'), 'utf8'),
      );
      const p2pkhHex = readFileSync(
        resolve(repoRoot, 'conformance/tests/basic-p2pkh/expected-script.hex'),
        'utf8',
      ).trim();
      const p2pkhArtifact: RunarArtifact = {
        ...makeFullCertifiedArtifact({ deployment: 'canonical-ctor' }),
        script: p2pkhHex,
        abi: {
          constructor: { params: [{ name: 'pubKeyHash', type: 'Addr' }] },
          methods: [{ name: 'unlock', params: [{ name: 'sig', type: 'Sig' }, { name: 'pubKey', type: 'PubKey' }], isPublic: true }],
        },
        constructorSlots: [{ paramIndex: 0, byteOffset: 2 }],
      };
      const pkh = '22'.repeat(20);
      const p2pkhContract = new RunarContract(p2pkhArtifact, [pkh]);
      const p2pkhDeployed = p2pkhContract.getLockingScript();
      const p2pkhSpecPath = join(tmpDir, 'deployed-p2pkh.json');
      writeFileSync(
        p2pkhSpecPath,
        JSON.stringify({
          name: 'basic-p2pkh-deployed',
          ir: p2pkhIr,
          templateHex: p2pkhHex,
          deployedHex: p2pkhDeployed,
          constructorSlots: p2pkhArtifact.constructorSlots,
          encodedConstructorArgs: [`14${pkh}`],
        }),
        'utf8',
      );
      const p2pkhOut = execFileSync(verifyBin, ['--verify-deployed', p2pkhSpecPath, '--json'], { encoding: 'utf8' });
      const p2pkhRes = JSON.parse(p2pkhOut);
      expect(p2pkhRes.ok).toBe(true);
      expect(p2pkhRes.assemblyMatch).toBe(true);
      expect(p2pkhRes.verificationScope).toBe('bound-program-and-assembly');
      expect(p2pkhRes.templateVerified).toBe(true);
      expect(p2pkhRes.deployedByteMatch).toBe(true);
      expect(p2pkhRes.deployedMinimalData).toBe(true);
      expect(p2pkhRes.theorem).toContain('compileHexSafe_complete_cf_acceptAgreesClean');
      expect(p2pkhRes.theorem).toContain('sdkGetLockingScript_splits_codePart_and_state');
      expect(p2pkhRes.theorem).not.toContain('txBound_verifyOnly_capstone');

      // Case 3 (Wave 89): Nested FixedArray state derivation via buildLeanDeployedVerifySpec -> runarVerify --verify-deployed
      const faScript = '00ab000400000000819c6951';
      const faArtifact: RunarArtifact = {
        ...makeFullCertifiedArtifact({
          deployment: 'parametric-ctor',
          scriptSha256: computeArtifactScriptSha256(faScript),
        }),
        script: faScript,
        abi: {
          constructor: {
            params: [
              { name: 'tag', type: 'ByteString' },
            ],
          },
          methods: [{ name: 'step', params: [], isPublic: true }],
        },
        constructorSlots: [{ paramIndex: 0, byteOffset: 0 }],
        codeSepIndexSlots: [{ byteOffset: 2, codeSepIndex: 1 }],
        codePartLenSlots: [{ byteOffset: 4 }],
        stateFields: [
          {
            name: 'grid',
            type: 'FixedArray<FixedArray<bigint, 2>, 2>',
            index: 1,
            initialValue: [
              [1n, 2n],
              [3n, 4n],
            ],
            fixedArray: {
              elementType: 'FixedArray<bigint, 2>',
              length: 2,
              syntheticNames: ['grid__0', 'grid__1', 'grid__2', 'grid__3'],
            },
          },
        ],
      };
      const faCertRes = verifyLeanCertificate(faArtifact);
      expect(faCertRes.valid).toBe(true);
      expect(verifyLeanCertificate(faArtifact, { requireDirect: true }).valid).toBe(false);
      const faContract = new RunarContract(faArtifact, ['aabbcc']);
      const faSpec = buildLeanDeployedVerifySpec(faContract, ['aabbcc'], { name: 'sdk-wave89-fixedarray' });
      expect(faSpec.stateFields?.[0]?.fixedArray?.syntheticNames).toEqual([
        'grid__0',
        'grid__1',
        'grid__2',
        'grid__3',
      ]);
      expect(faSpec.stateValues?.['grid']).toEqual([
        ['1', '2'],
        ['3', '4'],
      ]);
      const faSpecPath = join(tmpDir, 'deployed-fixedarray.json');
      writeFileSync(faSpecPath, JSON.stringify(faSpec), 'utf8');
      const faOut = execFileSync(verifyBin, ['--verify-deployed', faSpecPath, '--allow-assembly-only', '--json'], { encoding: 'utf8' });
      const faRes = JSON.parse(faOut);
      expect(faRes.ok).toBe(true);
      expect(faRes.assemblyMatch).toBe(true);
      expect(faRes.deployedByteMatch).toBe(true);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('Wave 107 (F10): deployVerifiedContract rejects template/spliced certificates by default and verifies abiSha256 / deployedScriptSha256 / hardeningTarget', async () => {
    const fakeProvider = { getFeeRate: vi.fn(), getUtxos: vi.fn() } as never;
    const fakeSigner = { getAddress: vi.fn() } as never;

    // 1. Default deployVerifiedContract refuses canonical-ctor template certificates
    const canonArtifact = makeFullCertifiedArtifact({ deployment: 'canonical-ctor' });
    await expect(
      deployVerifiedContract(canonArtifact, [], fakeProvider, fakeSigner, { satoshis: 1000 }),
    ).rejects.toThrow(/canonical-ctor/);

    // 2. Default deployVerifiedContract refuses post-splice direct deployments
    const splicedBase = makeFullCertifiedArtifact({ deployment: 'direct' });
    const splicedArtifact: RunarArtifact = {
      ...splicedBase,
      abi: {
        constructor: { params: [{ name: 'pubKeyHash', type: 'Addr' }] },
        methods: [{ name: 'unlock', params: [], isPublic: true }],
      },
      constructorSlots: [{ paramIndex: 0, byteOffset: 2 }],
    };
    splicedArtifact.leanCertificate = {
      ...splicedArtifact.leanCertificate!,
      abiSha256: computeArtifactAbiSha256(splicedArtifact.abi),
    };
    await expect(
      deployVerifiedContract(splicedArtifact, ['11'.repeat(20)], fakeProvider, fakeSigner, { satoshis: 1000 }),
    ).rejects.toThrow(/differs from certified template/);

    // 2b. Wave 112 (F10): Default deployVerifiedContract requires abiSha256
    const missingAbiHash = makeFullCertifiedArtifact({ deployment: 'direct' });
    await expect(
      deployVerifiedContract(missingAbiHash, [], fakeProvider, fakeSigner, { satoshis: 1000 }),
    ).rejects.toThrow(/abiSha256 is required/);

    // 3. abiSha256 binding catches tampered ABI metadata
    const baseArtifact = makeFullCertifiedArtifact({ deployment: 'direct' });
    const abiHash = computeArtifactAbiSha256(baseArtifact.abi);
    const abiBound = {
      ...baseArtifact,
      leanCertificate: { ...baseArtifact.leanCertificate!, abiSha256: abiHash },
    };
    expect(verifyLeanCertificate(abiBound, { requireAbiSha256: true }).valid).toBe(true);
    const tamperedAbi = {
      ...abiBound,
      abi: { ...abiBound.abi, methods: [{ name: 'tampered', params: [], isPublic: true }] },
    };
    const abiFail = verifyLeanCertificate(tamperedAbi, { requireAbiSha256: true });
    expect(abiFail.valid).toBe(false);
    expect(abiFail.reasons.some((r) => r.includes('abiSha256 mismatch'))).toBe(true);

    // 4. hardeningTarget === 'canonical-ctor-example' rejected when requireDirect=true
    const exHard = makeFullCertifiedArtifact({
      deployment: 'direct',
      hardeningTarget: 'canonical-ctor-example',
    });
    const exRes = verifyLeanCertificate(exHard, { requireDirect: true });
    expect(exRes.valid).toBe(false);
    expect(exRes.reasons.some((r) => r.includes('canonical-ctor-example'))).toBe(true);

    // 5. deployedScriptSha256 catches mismatch against final locking script
    const wrongDep = makeFullCertifiedArtifact({
      deployment: 'direct',
      deployedScriptSha256: '00'.repeat(32),
    });
    const depFail = verifyDeployedLockingScript(wrongDep, []);
    expect(depFail.valid).toBe(false);
    expect(depFail.reasons.some((r) => r.includes('deployedScriptSha256'))).toBe(true);

    // 6. Wave 112 (F10): deployVerifiedContract verifies actual tx output 0 locking script
    //    before broadcasting and allows valid direct + abiSha256-bound deployment.
    const validDeployArtifact = makeFullCertifiedArtifact({ deployment: 'direct' });
    validDeployArtifact.leanCertificate = {
      ...validDeployArtifact.leanCertificate!,
      abiSha256: computeArtifactAbiSha256(validDeployArtifact.abi),
    };
    const broadcastSpy = vi.fn().mockResolvedValue('ab'.repeat(32));
    const mockProvider = {
      getFeeRate: vi.fn().mockResolvedValue(100),
      getUtxos: vi.fn().mockResolvedValue([
        {
          txid: '11'.repeat(32),
          outputIndex: 0,
          satoshis: 50000,
          script: `76a914${'22'.repeat(20)}88ac`,
        },
      ]),
      broadcast: broadcastSpy,
      getTransaction: vi.fn().mockResolvedValue({
        txid: 'ab'.repeat(32),
        version: 1,
        inputs: [],
        outputs: [{ satoshis: 1000, script: validDeployArtifact.script }],
        locktime: 0,
      }),
    } as never;
    const mockSigner = {
      getAddress: vi.fn().mockResolvedValue('1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa'),
      getPublicKey: vi.fn().mockResolvedValue(`02${'33'.repeat(32)}`),
      sign: vi.fn().mockResolvedValue(`30440220${'11'.repeat(32)}0220${'22'.repeat(32)}41`),
    } as never;
    const deployed = await deployVerifiedContract(
      validDeployArtifact,
      [],
      mockProvider,
      mockSigner,
      { satoshis: 1000 },
    );
    expect(deployed.txid).toBe('ab'.repeat(32));
    expect(deployed.coverageLevel).toBe('deployed-exact');
    expect(broadcastSpy).toHaveBeenCalledTimes(1);
    const broadcastTx = broadcastSpy.mock.calls[0]![0];
    expect(broadcastTx.outputs[0].lockingScript.toHex().toLowerCase()).toBe(validDeployArtifact.script);
  });
});
