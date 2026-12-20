// ---------------------------------------------------------------------------
// runar-sdk/lean-certificate.ts — Runtime guard for Lean 4 proof certificates
// ---------------------------------------------------------------------------

import { Hash, Utils } from '@bsv/sdk';
import type { LeanCertificate, RunarArtifact } from 'runar-ir-schema';
import { RunarContract } from './contract.js';
import type { DeployOptions, TransactionData } from './types.js';
import type { Provider } from './providers/provider.js';
import type { Signer } from './signers/signer.js';

/** Allowed deployment modes produced by `runarVerify` / `runar compile --verify-lean`. */
const VALID_DEPLOYMENTS = new Set(['direct', 'canonical-ctor']);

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
}

export interface LeanCertificateVerificationResult {
  valid: boolean;
  reasons: string[];
  certificate?: LeanCertificate;
  computedScriptSha256?: string;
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
  artifact: Pick<RunarArtifact, 'script' | 'leanCertificate'>,
  options: VerifyLeanCertificateOptions = {},
): LeanCertificateVerificationResult {
  const {
    requireScriptSha256 = true,
    expectedFold,
    expectedTheoremPrefix = 'RunarVerification.',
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
      `leanCertificate.deployment must be "direct" or "canonical-ctor", got ${JSON.stringify(cert.deployment)}`,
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

  return {
    valid: reasons.length === 0,
    reasons,
    certificate: cert,
    computedScriptSha256,
  };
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
 * `artifact.script`) BEFORE instantiating `RunarContract`.
 */
export function createVerifiedContract(
  artifact: RunarArtifact,
  constructorArgs: unknown[],
  certOptions: VerifyLeanCertificateOptions = {},
): RunarContract {
  assertValidLeanCertificate(artifact, certOptions);
  return new RunarContract(artifact, constructorArgs);
}

/**
 * Fail-closed deployment helper: verifies the artifact's Lean 4 proof certificate
 * BEFORE constructing the contract, requesting funding UTXOs, signing, or
 * broadcasting any transaction.
 */
export async function deployVerifiedContract(
  artifact: RunarArtifact,
  constructorArgs: unknown[],
  provider: Provider,
  signer: Signer,
  deployOptions: DeployOptions = {},
  certOptions: VerifyLeanCertificateOptions = {},
): Promise<{ contract: RunarContract; txid: string; tx: TransactionData; certificate: LeanCertificate }> {
  const certificate = assertValidLeanCertificate(artifact, certOptions);
  const contract = new RunarContract(artifact, constructorArgs);
  const { txid, tx } = await contract.deploy(provider, signer, deployOptions);
  return { contract, txid, tx, certificate };
}
