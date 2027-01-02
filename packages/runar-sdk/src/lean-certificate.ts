// ---------------------------------------------------------------------------
// runar-sdk/lean-certificate.ts — Runtime guard for Lean 4 proof certificates
// ---------------------------------------------------------------------------

import { Hash, Utils } from '@bsv/sdk';
import { canonicalJsonStringify } from 'runar-ir-schema';
import type { ABI, LeanCertificate, RunarArtifact } from 'runar-ir-schema';
import { RunarContract, encodeArg } from './contract.js';
import type { DeployOptions, TransactionData } from './types.js';
import type { Provider } from './providers/provider.js';
import type { Signer } from './signers/signer.js';

/** Allowed deployment modes produced by `runarVerify` / `runar compile --verify-lean`. */
const VALID_DEPLOYMENTS = new Set(['direct', 'parametric-ctor', 'canonical-ctor']);

/** Allowed constant-folding modes produced by `runarVerify`. */
const VALID_FOLDS = new Set(['fold-off', 'fold-on']);

/** Strict lowercase 64-hex-char SHA-256 regex. */
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

/** Strict even-length hex regex. */
const EVEN_HEX_RE = /^(?:[0-9a-fA-F]{2})*$/;

export interface VerifyLeanCertificateOptions {
  /**
   * Require `leanCertificate.scriptSha256` to be present and match
   * `SHA-256(Buffer.from(artifact.script, 'hex'))`.
   * Defaults to `true` (fail closed against tampered artifact scripts).
   */
  requireScriptSha256?: boolean;
  /**
   * Optional expected constant-folding mode (`'fold-off'` or `'fold-on'`).
   */
  expectedFold?: 'fold-off' | 'fold-on';
  /**
   * Optional expected theorem prefix (defaults to `'RunarVerification.'`).
   */
  expectedTheoremPrefix?: string;
  /**
   * Wave 54 (audit finding F1): when `true`, reject `'canonical-ctor'` template
   * certificates and require `deployment === 'direct'` (proved directly on the
   * exact compiled bytes, not via canonical constructor placeholders).
   */
  requireDirect?: boolean;
  /**
   * Wave 54 (audit findings F1 / D4): when `true` in `createVerifiedContract` /
   * `deployVerifiedContract`, fail closed unless the instantiated contract's
   * exact final locking script (`contract.getLockingScript()`) matches the
   * certified `artifact.script` byte-for-byte with `deployment === 'direct'`
   * (no post-certification constructor splices, slot patches, or appended
   * `OP_RETURN <state>` bytes outside the certificate's SHA-256 digest).
   */
  requireExactLockingScript?: boolean;
  /**
   * Wave 60 (audit finding R6): when `true` alongside `requireExactLockingScript`,
   * accept stateful deployments whose final locking script is
   * `<certified artifact.script> || 6a || <serializedState>` (zero constructor
   * splices or inscription mutations; covered by Lean's post-Genesis `OP_RETURN`
   * theorem `runPostGenesisBytes_code_opReturn_state_eq`). Defaults to `false`.
   */
  allowStatefulOpReturnSuffix?: boolean;
  /**
   * Wave 107 (audit finding F10): when `true`, require `leanCertificate.abiSha256`
   * to be present and match `SHA-256(canonicalJsonStringify(artifact.abi))`.
   */
  requireAbiSha256?: boolean;
}

/**
 * Explicit certification coverage granularity for a deployed locking script (Waves 60 & 66, R6):
 * - `'deployed-exact'`: `deployment === 'direct'` and `getLockingScript() === artifact.script` byte-for-byte.
 * - `'direct-stateful-prefix'`: `deployment === 'direct'`, stateful artifact, and
 *   `getLockingScript() === artifact.script + '6a' + stateHex` (exact code prefix certified;
 *   trailing `OP_RETURN <state>` isolated by post-Genesis `runPostGenesisBytes`).
 * - `'direct-modified'`: `deployment === 'direct'`, stateful artifact, whose final locking script
 *   does NOT match `artifact.script` or `artifact.script + '6a' + ...` (e.g., inscription or
 *   constructor splicing altered the code prefix).
 * - `'direct-stateless'`: `deployment === 'direct'`, stateless artifact, whose code bytes were
 *   modified relative to `artifact.script` (e.g., constructor-slot splicing or inscription).
 * - `'template'`: `deployment === 'canonical-ctor'` (template-level certificate).
 */
export type DeployedCoverageLevel =
  | 'deployed-exact'
  | 'direct-stateful-prefix'
  | 'direct-modified'
  | 'direct-stateless'
  | 'template';

export interface LeanCertificateVerificationResult {
  valid: boolean;
  reasons: string[];
  certificate?: LeanCertificate;
  computedScriptSha256?: string;
  /**
   * Wave 54 (audit finding F1): distinguishes whether the certificate covers
   * the template artifact (`'template'`) or a direct un-spliced script (`'direct'`).
   */
  scope?: 'direct' | 'template';
}

export interface DeployedLockingScriptVerificationResult
  extends LeanCertificateVerificationResult {
  /** Whether `artifact.script` matched `leanCertificate.scriptSha256`. */
  templateMatched: boolean;
  /**
   * True ONLY when `certificate.deployment === 'direct'` AND the exact final
   * locking script returned by `contract.getLockingScript()` equals
   * `artifact.script` byte-for-byte (zero post-certification splices, patches,
   * inscription envelopes, or appended state suffixes).
   */
  exactLockingScriptCovered: boolean;
  /**
   * Wave 60 (audit finding R6): explicit coverage level distinguishing exact
   * byte-for-byte deployed match, stateful `OP_RETURN <state>` prefix match,
   * direct-but-spliced deployments, and template-only certificates.
   */
  coverageLevel?: DeployedCoverageLevel;
  /** Lowercase hex of `contract.getLockingScript()`. */
  finalLockingScript?: string;
  /** Lowercase SHA-256 hex digest of `contract.getLockingScript()`. */
  finalLockingScriptSha256?: string;
}

/**
 * Compute the lowercase SHA-256 hex digest of an artifact's raw locking-script
 * bytes (matching `runar compile --verify-lean` and `LeanCertificate.scriptSha256`).
 */
export function computeArtifactScriptSha256(scriptHex: string): string {
  if (typeof scriptHex !== 'string' || !EVEN_HEX_RE.test(scriptHex)) {
    throw new Error('computeArtifactScriptSha256: artifact.script must be an even-length hex string');
  }
  return Utils.toHex(Hash.sha256(Utils.toArray(scriptHex, 'hex')));
}

/**
 * Wave 107 (audit finding F10): compute the lowercase SHA-256 hex digest of an
 * artifact's canonical ABI JSON (binding method names, param types, and sighash metadata).
 */
export function computeArtifactAbiSha256(abi: ABI): string {
  const canonical = canonicalJsonStringify(abi);
  return Utils.toHex(Hash.sha256(Utils.toArray(canonical, 'utf8')));
}

/**
 * Validate a `RunarArtifact`'s attached `leanCertificate` before deployment or
 * wallet signing. Checks:
 *   1. `artifact.leanCertificate` is present and well-formed.
 *   2. `compilerAxioms === 0` (zero compiler/codegen axioms in the TCB).
 *   3. `nativeDecideInTCB === false` (Lean compiler not in the theorem's TCB).
 *   4. `theorem` is non-empty and matches `expectedTheoremPrefix` (`RunarVerification.`).
 *   5. `deployment` is `'direct'` or `'canonical-ctor'`, and `fold` is `'fold-off'`
 *      or `'fold-on'` (and matches `expectedFold` if provided).
 *   6. `scriptSha256` matches `SHA-256(bytes(artifact.script))` (required by default),
 *      preventing certificate reuse or post-certification script tampering.
 */
export function verifyLeanCertificate(
  artifact: Pick<RunarArtifact, 'script' | 'leanCertificate'> & { abi?: ABI },
  options: VerifyLeanCertificateOptions = {},
): LeanCertificateVerificationResult {
  const {
    requireScriptSha256 = true,
    expectedFold,
    expectedTheoremPrefix = 'RunarVerification.',
    requireDirect = false,
    requireAbiSha256 = false,
  } = options;

  const reasons: string[] = [];
  const cert = artifact?.leanCertificate;

  if (!cert || typeof cert !== 'object') {
    return {
      valid: false,
      reasons: ['artifact.leanCertificate is missing'],
    };
  }

  if (typeof cert.theorem !== 'string' || cert.theorem.trim().length === 0) {
    reasons.push('leanCertificate.theorem must be a non-empty string');
  } else if (expectedTheoremPrefix && !cert.theorem.startsWith(expectedTheoremPrefix)) {
    reasons.push(
      `leanCertificate.theorem must start with "${expectedTheoremPrefix}", got "${cert.theorem}"`,
    );
  }

  if (typeof cert.deployment !== 'string' || !VALID_DEPLOYMENTS.has(cert.deployment)) {
    reasons.push(
      `leanCertificate.deployment must be "direct", "parametric-ctor", or "canonical-ctor", got ${JSON.stringify(cert.deployment)}`,
    );
  } else if (requireDirect && cert.deployment !== 'direct') {
    reasons.push(
      `leanCertificate.deployment must be "direct" when requireDirect=true, got "${cert.deployment}" (template certificate)`,
    );
  }

  if (typeof cert.fold !== 'string' || !VALID_FOLDS.has(cert.fold)) {
    reasons.push(
      `leanCertificate.fold must be "fold-off" or "fold-on", got ${JSON.stringify(cert.fold)}`,
    );
  } else if (expectedFold && cert.fold !== expectedFold) {
    reasons.push(
      `leanCertificate.fold expected "${expectedFold}", got "${cert.fold}"`,
    );
  }

  if (cert.compilerAxioms !== 0) {
    reasons.push(
      `leanCertificate.compilerAxioms must be 0, got ${JSON.stringify(cert.compilerAxioms)}`,
    );
  }

  if (cert.nativeDecideInTCB !== false) {
    reasons.push(
      `leanCertificate.nativeDecideInTCB must be false, got ${JSON.stringify(cert.nativeDecideInTCB)}`,
    );
  }

  let computedScriptSha256: string | undefined;
  if (typeof artifact.script !== 'string' || !EVEN_HEX_RE.test(artifact.script)) {
    reasons.push('artifact.script must be an even-length hex string');
  } else {
    computedScriptSha256 = computeArtifactScriptSha256(artifact.script);
  }

  if (cert.scriptSha256 === undefined) {
    if (requireScriptSha256) {
      reasons.push('leanCertificate.scriptSha256 is required but missing');
    }
  } else if (typeof cert.scriptSha256 !== 'string' || !SHA256_HEX_RE.test(cert.scriptSha256)) {
    reasons.push(
      `leanCertificate.scriptSha256 must be a 64-character lowercase hex digest, got ${JSON.stringify(cert.scriptSha256)}`,
    );
  } else if (computedScriptSha256 !== undefined && cert.scriptSha256 !== computedScriptSha256) {
    reasons.push(
      `leanCertificate.scriptSha256 mismatch: certificate has ${cert.scriptSha256}, artifact.script hashes to ${computedScriptSha256}`,
    );
  }

  // Wave 107 (audit finding F10): optional provenance/ABI/target bindings.
  if (cert.hardeningTarget === 'canonical-ctor-example' && requireDirect) {
    reasons.push(
      'leanCertificate.hardeningTarget is "canonical-ctor-example" (example-only hardening is forbidden when requireDirect=true)',
    );
  }

  if (cert.abiSha256 === undefined) {
    if (requireAbiSha256) {
      reasons.push('leanCertificate.abiSha256 is required but missing');
    }
  } else if (typeof cert.abiSha256 !== 'string' || !SHA256_HEX_RE.test(cert.abiSha256)) {
    reasons.push(
      `leanCertificate.abiSha256 must be a 64-character lowercase hex digest, got ${JSON.stringify(cert.abiSha256)}`,
    );
  } else if (artifact.abi !== undefined) {
    const computedAbiSha256 = computeArtifactAbiSha256(artifact.abi);
    if (cert.abiSha256 !== computedAbiSha256) {
      reasons.push(
        `leanCertificate.abiSha256 mismatch: certificate has ${cert.abiSha256}, artifact.abi hashes to ${computedAbiSha256}`,
      );
    }
  } else if (requireAbiSha256) {
    reasons.push('artifact.abi is missing while requireAbiSha256=true');
  }

  if (
    cert.deployedScriptSha256 !== undefined &&
    (typeof cert.deployedScriptSha256 !== 'string' || !SHA256_HEX_RE.test(cert.deployedScriptSha256))
  ) {
    reasons.push(
      `leanCertificate.deployedScriptSha256 must be a 64-character lowercase hex digest, got ${JSON.stringify(cert.deployedScriptSha256)}`,
    );
  }

  return {
    valid: reasons.length === 0,
    reasons,
    certificate: cert,
    computedScriptSha256,
    scope: cert.deployment === 'direct' ? 'direct' : 'template',
  };
}

/**
 * Classify how a concrete `contract.getLockingScript()` relates to the certified
 * `artifact.script` and `certificate.deployment` (Wave 60, audit finding R6).
 */
function classifyCoverageLevel(
  artifact: RunarArtifact,
  deployment: string,
  finalLockingScript: string,
): DeployedCoverageLevel {
  if (deployment !== 'direct') {
    return 'template';
  }
  const certifiedHex = artifact.script.toLowerCase();
  if (finalLockingScript === certifiedHex) {
    return 'deployed-exact';
  }
  const hasStateFields = Array.isArray(artifact.stateFields) && artifact.stateFields.length > 0;
  if (hasStateFields) {
    return finalLockingScript.startsWith(`${certifiedHex}6a`)
      ? 'direct-stateful-prefix'
      : 'direct-modified';
  }
  return 'direct-stateless';
}

/**
 * Wave 60 (audit finding R6): verify an already-instantiated `RunarContract`
 * immediately before deployment so post-construction mutations (such as attaching
 * an inscription or altering state) cannot bypass verification.
 */
export function verifyContractInstance(
  contract: RunarContract,
  options: VerifyLeanCertificateOptions = {},
): DeployedLockingScriptVerificationResult {
  const artifact = contract.artifact;
  const base = verifyLeanCertificate(artifact, {
    ...options,
    requireDirect: options.requireDirect || options.requireExactLockingScript,
  });
  const reasons = [...base.reasons];
  const templateMatched = base.valid;

  let finalLockingScript: string | undefined;
  let finalLockingScriptSha256: string | undefined;
  let exactLockingScriptCovered = false;
  let coverageLevel: DeployedCoverageLevel | undefined;

  if (base.valid && base.certificate) {
    finalLockingScript = contract.getLockingScript().toLowerCase();
    finalLockingScriptSha256 = computeArtifactScriptSha256(finalLockingScript);
    coverageLevel = classifyCoverageLevel(artifact, base.certificate.deployment, finalLockingScript);
    exactLockingScriptCovered = coverageLevel === 'deployed-exact';

    const statefulPrefixAllowed =
      options.allowStatefulOpReturnSuffix === true && coverageLevel === 'direct-stateful-prefix';

    if (
      base.certificate.deployedScriptSha256 !== undefined &&
      finalLockingScriptSha256 !== base.certificate.deployedScriptSha256
    ) {
      reasons.push(
        `deployed locking script SHA-256 (${finalLockingScriptSha256}) does not match leanCertificate.deployedScriptSha256 (${base.certificate.deployedScriptSha256})`,
      );
    }

    if (options.requireExactLockingScript && !exactLockingScriptCovered && !statefulPrefixAllowed) {
      reasons.push(
        `deployed locking script SHA-256 (${finalLockingScriptSha256}, coverageLevel=${coverageLevel}) differs from certified template artifact.script SHA-256 (${base.computedScriptSha256}); bake constructor args and certify the exact final bytes before funding`,
      );
    }
  }

  return {
    ...base,
    valid: reasons.length === 0,
    reasons,
    templateMatched,
    exactLockingScriptCovered,
    coverageLevel,
    finalLockingScript,
    finalLockingScriptSha256,
  };
}

/**
 * Wave 54 / Wave 60 (audit findings F1 / D4 / R6): inspect BOTH the template certificate AND
 * the exact final locking script bytes produced by `RunarContract.getLockingScript()`
 * for concrete `constructorArgs` (after constructor-slot splicing, code-separator
 * offset adjustments, code-part length pin patching, and optional state suffix).
 *
 * Reports `coverageLevel` (`'deployed-exact' | 'direct-stateful-prefix' | 'direct-stateless' | 'template'`)
 * and `exactLockingScriptCovered` (`true` iff `coverageLevel === 'deployed-exact'`).
 */
export function verifyDeployedLockingScript(
  artifact: RunarArtifact,
  constructorArgs: unknown[],
  options: VerifyLeanCertificateOptions = {},
): DeployedLockingScriptVerificationResult {
  const base = verifyLeanCertificate(artifact, {
    ...options,
    requireDirect: options.requireDirect || options.requireExactLockingScript,
  });
  if (!base.valid || !base.certificate) {
    return {
      ...base,
      templateMatched: false,
      exactLockingScriptCovered: false,
    };
  }
  const contract = new RunarContract(artifact, constructorArgs);
  return verifyContractInstance(contract, options);
}

/**
 * Fail-closed assertion wrapper around {@link verifyLeanCertificate}.
 * Throws an Error listing every failed check if the artifact's Lean certificate
 * is missing, malformed, has non-zero compiler axioms, relies on `native_decide`,
 * or does not match `artifact.script`'s SHA-256 digest.
 */
export function assertValidLeanCertificate(
  artifact: Pick<RunarArtifact, 'script' | 'leanCertificate'>,
  options: VerifyLeanCertificateOptions = {},
): LeanCertificate {
  const res = verifyLeanCertificate(artifact, options);
  if (!res.valid || !res.certificate) {
    throw new Error(`Invalid Lean 4 certificate: ${res.reasons.join('; ')}`);
  }
  return res.certificate;
}

/**
 * Fail-closed contract factory: verifies the artifact's Lean 4 proof certificate
 * (0 compiler axioms, `nativeDecideInTCB === false`, SHA-256 match against
 * `artifact.script`) BEFORE instantiating `RunarContract`, and when
 * `certOptions.requireExactLockingScript` is `true`, verifies the exact returned
 * `RunarContract` instance's `getLockingScript()` directly (no double-instantiation).
 */
export function createVerifiedContract(
  artifact: RunarArtifact,
  constructorArgs: unknown[],
  certOptions: VerifyLeanCertificateOptions = {},
): RunarContract {
  assertValidLeanCertificate(artifact, {
    ...certOptions,
    requireDirect: certOptions.requireDirect || certOptions.requireExactLockingScript,
  });
  const contract = new RunarContract(artifact, constructorArgs);
  if (certOptions.requireExactLockingScript) {
    const dep = verifyContractInstance(contract, certOptions);
    if (!dep.valid || !dep.certificate) {
      throw new Error(`Invalid Lean 4 deployment certificate: ${dep.reasons.join('; ')}`);
    }
  }
  return contract;
}

/**
 * Fail-closed deployment helper: verifies the artifact's Lean 4 proof certificate
 * AND the exact `RunarContract` instance's final `getLockingScript()` immediately
 * before requesting funding UTXOs, signing, or broadcasting any transaction (no
 * post-check re-instantiation or inscription mutation window — Wave 60, R6).
 *
 * Wave 107 (audit finding F10): `requireExactLockingScript` defaults to `true`
 * so template-only or post-splice certificates are rejected by default unless the
 * caller explicitly opts into `{ requireExactLockingScript: false }` (or
 * `{ allowStatefulOpReturnSuffix: true }` for direct stateful prefix matches).
 */
/**
 * Fail-closed deployment helper: verifies the artifact's Lean 4 proof certificate
 * AND the exact `RunarContract` instance's final `getLockingScript()` immediately
 * before requesting funding UTXOs, signing, or broadcasting any transaction (no
 * post-check re-instantiation or inscription mutation window — Wave 60, R6).
 *
 * Wave 107 / Wave 112 (audit finding F10):
 * - `requireExactLockingScript` defaults to `true` (rejecting template-only or
 *   post-splice certificates by default unless explicitly opted out).
 * - `requireAbiSha256` defaults to `true` (binding ABI method names/types/sighash
 *   metadata against post-certification tampering unless explicitly opted out).
 * - Intercepts `provider.broadcast(tx)` before network transmission and asserts
 *   that `tx.outputs[0].lockingScript` matches `dep.finalLockingScript` byte-for-byte!
 */
export async function deployVerifiedContract(
  artifact: RunarArtifact,
  constructorArgs: unknown[],
  provider: Provider,
  signer: Signer,
  deployOptions: DeployOptions = {},
  certOptions: VerifyLeanCertificateOptions = {},
): Promise<{
  contract: RunarContract;
  txid: string;
  tx: TransactionData;
  certificate: LeanCertificate;
  coverageLevel: DeployedCoverageLevel;
}> {
  const effectiveOptions: VerifyLeanCertificateOptions = {
    ...certOptions,
    requireExactLockingScript: certOptions.requireExactLockingScript ?? true,
    requireAbiSha256: certOptions.requireAbiSha256 ?? true,
  };
  const certificate = assertValidLeanCertificate(artifact, {
    ...effectiveOptions,
    requireDirect: effectiveOptions.requireDirect || effectiveOptions.requireExactLockingScript,
  });
  const contract = new RunarContract(artifact, constructorArgs);
  const dep = verifyContractInstance(contract, effectiveOptions);
  if (!dep.valid || !dep.certificate || !dep.coverageLevel || !dep.finalLockingScript) {
    throw new Error(`Invalid Lean 4 deployment certificate: ${dep.reasons.join('; ')}`);
  }
  const expectedLockHex = dep.finalLockingScript;
  const guardedProvider: Provider = Object.assign(Object.create(provider), {
    async broadcast(tx: Parameters<Provider['broadcast']>[0]): Promise<string> {
      const out0Hex = tx?.outputs?.[0]?.lockingScript?.toHex?.()?.toLowerCase();
      if (out0Hex !== expectedLockHex) {
        throw new Error(
          `Invalid Lean 4 deployment transaction: output 0 locking script (${out0Hex ?? 'missing'}) does not match verified locking script (${expectedLockHex})`,
        );
      }
      return provider.broadcast(tx);
    },
  });
  const { txid, tx } = await contract.deploy(guardedProvider, signer, deployOptions);
  return { contract, txid, tx, certificate, coverageLevel: dep.coverageLevel };
}

/**
 * Wave 74: JSON specification consumed directly by `runarVerify --verify-deployed <spec.json>`
 * (backed by Lean's `DeployedLockingScriptCapstone.sdkGetLockingScript_bsvConsensus_txBound_verifyOnly_capstone`).
 */
export type LeanDeployedStateVal = string | boolean | LeanDeployedStateVal[];

export interface LeanDeployedVerifySpec {
  name: string;
  templateHex: string;
  deployedHex: string;
  constructorSlots: Array<{ paramIndex: number; byteOffset: number }>;
  codeSepIndexSlots: Array<{ byteOffset: number; codeSepIndex: number }>;
  codePartLenSlots: Array<{ byteOffset: number }>;
  encodedConstructorArgs: string[];
  inscription?: { contentType: string; dataHex: string };
  stateHex?: string;
  stateFields?: Array<{
    name: string;
    type: string;
    index: number;
    fixedArray?: { elementType: string; length: number; syntheticNames: string[] };
  }>;
  stateValues?: Record<string, LeanDeployedStateVal>;
  ir?: unknown;
}

export interface BuildLeanDeployedVerifySpecOptions {
  /** Override the spec name (defaults to `artifact.contractName`). */
  name?: string;
  /** Override `deployedHex` (e.g. to verify an on-chain/external script against the contract). */
  deployedHex?: string;
  /** Include `artifact.ir.anf` in the spec when present (defaults to `true`). */
  includeIr?: boolean;
}

/**
 * Wave 74: Build the exact JSON specification consumed by Lean's
 * `runarVerify --verify-deployed <spec.json>` from a live `RunarContract` instance
 * and its constructor arguments. Pure and browser-safe (zero Node dependencies).
 */
export function buildLeanDeployedVerifySpec(
  contract: RunarContract,
  constructorArgs: unknown[],
  options: BuildLeanDeployedVerifySpecOptions = {},
): LeanDeployedVerifySpec {
  const artifact = contract.artifact;
  const computedDeployed = contract.getLockingScript().toLowerCase();
  const codePartHex = contract.getCodePartHex().toLowerCase();
  const deployedHex = (options.deployedHex ?? computedDeployed).toLowerCase();

  let stateHex: string | undefined;
  if (computedDeployed.length > codePartHex.length && computedDeployed.startsWith(`${codePartHex}6a`)) {
    stateHex = computedDeployed.slice(codePartHex.length + 2);
  }

  const ctorSlots = (artifact.constructorSlots ?? []).map((s) => ({
    paramIndex: s.paramIndex,
    byteOffset: s.byteOffset,
  }));
  const csSlots = (artifact.codeSepIndexSlots ?? []).map((s) => ({
    byteOffset: s.byteOffset,
    codeSepIndex: s.codeSepIndex,
  }));
  const lenSlots = (artifact.codePartLenSlots ?? []).map((s) => ({
    byteOffset: s.byteOffset,
  }));

  const maxParamIdx = ctorSlots.reduce((m, s) => Math.max(m, s.paramIndex), constructorArgs.length - 1);
  const encodedConstructorArgs: string[] = [];
  for (let i = 0; i <= maxParamIdx; i++) {
    if (i < constructorArgs.length && constructorArgs[i] !== undefined) {
      encodedConstructorArgs.push(encodeArg(constructorArgs[i]).toLowerCase());
    } else {
      encodedConstructorArgs.push('00');
    }
  }

  const spec: LeanDeployedVerifySpec = {
    name: options.name ?? artifact.contractName,
    templateHex: artifact.script.toLowerCase(),
    deployedHex,
    constructorSlots: ctorSlots,
    codeSepIndexSlots: csSlots,
    codePartLenSlots: lenSlots,
    encodedConstructorArgs,
  };

  if (contract.inscription) {
    spec.inscription = {
      contentType: contract.inscription.contentType,
      dataHex: contract.inscription.data.toLowerCase(),
    };
  }
  if (stateHex && stateHex.length > 0) {
    spec.stateHex = stateHex;
    // Wave 85 & Wave 89: emit scalar and FixedArray stateFields + stateValues so Lean's
    // `--verify-deployed` independently derives and cross-checks `stateHex` via `sdkSerializeState`.
    const rawFields = artifact.stateFields ?? [];
    if (rawFields.length > 0) {
      const stateRecord = contract.state;
      const unwrapLeaf = (ty: string): string => {
        let cur = ty.trim();
        while (cur.startsWith('FixedArray<') && cur.endsWith('>')) {
          const inner = cur.slice('FixedArray<'.length, -1);
          let depth = 0;
          let splitAt = -1;
          for (let i = inner.length - 1; i >= 0; i--) {
            const ch = inner[i]!;
            if (ch === '>') depth++;
            else if (ch === '<') depth--;
            else if (ch === ',' && depth === 0) { splitAt = i; break; }
          }
          if (splitAt < 0) break;
          cur = inner.slice(0, splitAt).trim();
        }
        return cur;
      };
      const serializeVal = (val: unknown, leafTy: string): LeanDeployedStateVal | undefined => {
        if (Array.isArray(val)) {
          const out: LeanDeployedStateVal[] = [];
          for (const el of val) {
            const s = serializeVal(el, leafTy);
            if (s === undefined) return undefined;
            out.push(s);
          }
          return out;
        }
        if (leafTy === 'bigint' && (typeof val === 'bigint' || typeof val === 'number')) {
          return BigInt(val).toString(10);
        }
        if (leafTy === 'boolean' && typeof val === 'boolean') {
          return val;
        }
        if (typeof val === 'string') {
          return val.toLowerCase();
        }
        return undefined;
      };
      const stateValues: Record<string, LeanDeployedStateVal> = {};
      let allSerializable = true;
      for (const f of rawFields) {
        const leafTy = f.fixedArray ? unwrapLeaf(f.type) : f.type;
        if (f.fixedArray) {
          const grouped = stateRecord[f.name];
          let hadGrouped = false;
          if (grouped !== undefined) {
            const sv = serializeVal(grouped, leafTy);
            if (sv === undefined) { allSerializable = false; break; }
            stateValues[f.name] = sv;
            hadGrouped = true;
          }
          let allSynthPresent = true;
          for (const sn of f.fixedArray.syntheticNames) {
            if (sn in stateRecord && stateRecord[sn] !== undefined) {
              const sv = serializeVal(stateRecord[sn], leafTy);
              if (sv === undefined) { allSerializable = false; break; }
              stateValues[sn] = sv;
            } else {
              allSynthPresent = false;
            }
          }
          if (!allSerializable || (!hadGrouped && !allSynthPresent)) {
            allSerializable = false;
            break;
          }
        } else {
          const sv = serializeVal(stateRecord[f.name], leafTy);
          if (sv === undefined) { allSerializable = false; break; }
          stateValues[f.name] = sv;
        }
      }
      if (allSerializable) {
        spec.stateFields = rawFields.map((f) =>
          f.fixedArray
            ? {
                name: f.name,
                type: f.type,
                index: f.index,
                fixedArray: {
                  elementType: f.fixedArray.elementType,
                  length: f.fixedArray.length,
                  syntheticNames: [...f.fixedArray.syntheticNames],
                },
              }
            : { name: f.name, type: f.type, index: f.index },
        );
        spec.stateValues = stateValues;
      }
    }
  }
  if (options.includeIr !== false && artifact.ir?.anf) {
    spec.ir = artifact.ir.anf;
  }
  return spec;
}
