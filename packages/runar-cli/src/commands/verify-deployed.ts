// ---------------------------------------------------------------------------
// runar-cli/commands/verify-deployed.ts — Wave 74: Lean 4 deployed-script
// translation validation (`runar verify-deployed <artifact>`)
// ---------------------------------------------------------------------------

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { InputLimits } from 'runar-ir-schema';
import { RunarContract, buildLeanDeployedVerifySpec } from 'runar-sdk';
import type { RunarArtifact } from 'runar-sdk';
import { readBoundedFile } from '../input-bounds.js';
import { locateRunarVerifyBin } from './compile.js';
import { parseConstructorArgs } from './deploy.js';

export interface VerifyDeployedCommandOptions {
  args?: string[];
  deployedHex?: string;
  inscriptionType?: string;
  inscriptionData?: string;
  fold?: boolean;
  ecOpt?: boolean;
  requireDirect?: boolean;
  allowAssemblyOnly?: boolean;
  json?: boolean;
}

export interface LeanDeployedVerifyOutput {
  schemaVersion: number;
  mode: string;
  name: string;
  ok: boolean;
  assemblyMatch: boolean;
  verificationScope: string;
  deployedByteMatch: boolean;
  codePrefixClean: boolean;
  inscriptionClean: boolean;
  deployedMinimalData: boolean;
  stateSplitExact: boolean;
  templateVerified: boolean | null;
  codeBytes: number;
  codePartBytes: number;
  deployedBytes: number;
  theorem: string | null;
  error: string | null;
}

// X-0047: Lean verifier binary is located from trusted roots only (explicit
// RUNAR_VERIFY_BIN or walk-up from this CLI module's own directory via
// locateRunarVerifyBin), never from the artifact's directory or process.cwd().
const CLI_COMMANDS_DIR = path.dirname(fileURLToPath(import.meta.url));

/**
 * Translation-validate a concrete deployed locking script (after constructor
 * arg splicing, `codeSepIndexSlots` adjustment, `codePartLenSlots` patching,
 * optional 1sat ordinals inscription, and optional `OP_RETURN <state>` suffix)
 * directly against Lean's verified `runarVerify --verify-deployed` oracle.
 */
export async function verifyDeployedCommand(
  artifactArg: string,
  options: VerifyDeployedCommandOptions = {},
): Promise<LeanDeployedVerifyOutput | null> {
  const artifactPath = path.resolve(process.cwd(), artifactArg);
  let artifact: RunarArtifact;
  try {
    const raw = readBoundedFile(artifactPath, InputLimits.MAX_IR_BYTES);
    artifact = JSON.parse(raw) as RunarArtifact;
  } catch (err) {
    console.error(`Failed to load artifact: ${(err as Error).message}`);
    process.exitCode = 1;
    return null;
  }

  let parsedArgs: unknown[];
  try {
    parsedArgs = parseConstructorArgs(artifact, options.args);
  } catch (err) {
    console.error(`Invalid constructor args: ${(err as Error).message}`);
    process.exitCode = 1;
    return null;
  }

  let contract: RunarContract;
  try {
    contract = new RunarContract(artifact, parsedArgs);
    if (options.inscriptionType !== undefined || options.inscriptionData !== undefined) {
      if (!options.inscriptionType || !options.inscriptionData) {
        throw new Error('Both --inscription-type and --inscription-data must be specified together');
      }
      contract.withInscription({
        contentType: options.inscriptionType,
        data: options.inscriptionData,
      });
    }
  } catch (err) {
    console.error(`Failed to assemble deployed contract: ${(err as Error).message}`);
    process.exitCode = 1;
    return null;
  }

  let verifyBin: string | null;
  try {
    verifyBin = locateRunarVerifyBin(CLI_COMMANDS_DIR);
  } catch (err) {
    console.error(`Lean verification error: ${(err as Error).message}`);
    process.exitCode = 1;
    return null;
  }
  if (!verifyBin) {
    console.error(
      'Lean verifier binary `runarVerify` not found. Build it with `cd runar-verification && lake build runarVerify` or set RUNAR_VERIFY_BIN.',
    );
    process.exitCode = 1;
    return null;
  }

  const spec = buildLeanDeployedVerifySpec(contract, parsedArgs, {
    deployedHex: options.deployedHex,
  });

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'runar-cli-verify-deployed-'));
  const specPath = path.join(tmpDir, 'deployed-spec.json');
  try {
    const serialized = JSON.stringify(spec, (_k, v) => (typeof v === 'bigint' ? `${v}n` : v));
    fs.writeFileSync(specPath, serialized, 'utf-8');

    const cliArgs = ['--verify-deployed', specPath, '--json'];
    if (options.fold) cliArgs.push('--fold');
    if (options.ecOpt) cliArgs.push('--ec-opt');
    if (options.requireDirect) cliArgs.push('--require-direct');
    if (options.allowAssemblyOnly) cliArgs.push('--allow-assembly-only');

    let stdout: string;
    try {
      stdout = execFileSync(verifyBin, cliArgs, {
        encoding: 'utf-8',
        maxBuffer: 16 * 1024 * 1024,
      });
    } catch (err) {
      const execErr = err as { stdout?: string; stderr?: string; message?: string };
      stdout = (execErr.stdout ?? '').trim();
      if (!stdout) {
        console.error(
          `Lean deployed verification failed: ${(execErr.stderr ?? execErr.message ?? 'unknown error').trim()}`,
        );
        process.exitCode = 1;
        return null;
      }
    }

    const parsed = JSON.parse(stdout.trim()) as LeanDeployedVerifyOutput;
    if (options.json) {
      console.log(JSON.stringify(parsed));
    } else if (parsed.ok) {
      const label =
        parsed.verificationScope === 'assembly-only'
          ? 'ASSEMBLY MATCH ONLY (no template IR certified)'
          : `DEPLOYED VERIFIED (${parsed.verificationScope})`;
      console.log(
        `${label}: ${parsed.name} (${parsed.codeBytes}B code / ${parsed.codePartBytes}B codePart / ${parsed.deployedBytes}B deployed, clean=${parsed.codePrefixClean}, minimalData=${parsed.deployedMinimalData}, stateSplitExact=${parsed.stateSplitExact}) — ${parsed.theorem ?? 'none'}`,
      );
    } else {
      console.error(`DEPLOYED FAILED: ${parsed.name} — ${parsed.error ?? 'verification rejected'}`);
    }

    if (!parsed.ok) {
      process.exitCode = 1;
    }
    return parsed;
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}
