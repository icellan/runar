// ---------------------------------------------------------------------------
// runar-cli/commands/verify.ts — Verify a deployed contract
// ---------------------------------------------------------------------------

import * as path from 'node:path';
import { STATE_FIELD_WIDTHS, abiValueEncoding } from 'runar-ir-schema';
import { MAX_ARTIFACT_BYTES, readBoundedFile } from '../input-bounds.js';
import {
  WhatsOnChainProvider,
  RunarContract,
  extractConstructorArgs,
  extractStateFromScript,
  findLastOpReturn,
  parseInscriptionEnvelope,
} from 'runar-sdk';
import type { RunarArtifact, Inscription } from 'runar-sdk';

interface VerifyCommandOptions {
  artifact: string;
  network: string;
}

/**
 * Verify that a deployed transaction's locking script matches a compiled
 * artifact.
 *
 * Fetches the transaction from the blockchain, reads the constructor args
 * (and, for a stateful contract, the state) out of its first output's
 * locking script, rebuilds that locking script from the artifact with those
 * values, and requires the two to be byte-identical. Reports the args and
 * state on a match; exits non-zero on anything else.
 */
export async function verifyCommand(
  txid: string,
  options: VerifyCommandOptions,
): Promise<void> {
  // Validate network
  const network = options.network as 'mainnet' | 'testnet';
  if (network !== 'mainnet' && network !== 'testnet') {
    console.error(`Invalid network: ${options.network}. Use 'mainnet' or 'testnet'.`);
    process.exitCode = 1;
    return;
  }

  // Load artifact
  const artifactPath = path.resolve(process.cwd(), options.artifact);
  let artifact: RunarArtifact;
  try {
    const raw = readBoundedFile(artifactPath, MAX_ARTIFACT_BYTES);
    artifact = JSON.parse(raw) as RunarArtifact;
  } catch (err) {
    console.error(`Failed to load artifact: ${(err as Error).message}`);
    process.exitCode = 1;
    return;
  }

  console.log(`Verifying contract: ${artifact.contractName}`);
  console.log(`  TXID: ${txid}`);
  console.log(`  Network: ${network}`);
  console.log('');

  // Fetch the transaction
  const provider = new WhatsOnChainProvider(network);

  let onChainScript: string;
  try {
    const tx = await provider.getTransaction(txid);

    if (tx.outputs.length === 0) {
      console.error('Transaction has no outputs.');
      process.exitCode = 1;
      return;
    }

    // The contract output is expected to be at index 0
    onChainScript = tx.outputs[0]!.script;

    console.log(`  On-chain script (output 0): ${truncateHex(escapeForTerminal(onChainScript, 1 << 30, false))}`);
    console.log(`  Artifact script:            ${truncateHex(artifact.script)}`);
    console.log('');
  } catch (err) {
    console.error(`Failed to fetch transaction: ${escapeForTerminal((err as Error).message, 2000, false)}`);
    process.exitCode = 1;
    return;
  }

  // F-0182: an artifact that predates `stateFields[].ctorParamIndex` does not
  // say which constructor argument seeds a state field, and the SDK refuses to
  // build it. Nothing can be compared, so the verdict is neither MATCH nor
  // MISMATCH: say so, and ask for a recompile.
  const undeclared = (artifact.stateFields ?? []).filter((f) => {
    const init = (f as { initialValue?: unknown }).initialValue;
    return (init === undefined || init === null) && (f as { ctorParamIndex?: unknown }).ctorParamIndex === undefined;
  });
  if (undeclared.length > 0) {
    console.log('Verification result: ARTIFACT OUTDATED');
    console.log(
      `  State field(s) ${undeclared.map((f) => `'${escapeForTerminal(f.name, 200, false)}'`).join(', ')} ` +
        'carry neither initialValue nor ctorParamIndex: the artifact predates ctorParamIndex.',
    );
    console.log('  Recompile the contract and retry. Nothing was compared.');
    process.exitCode = 1;
    return;
  }

  // F-0157: the artifact's `script` is the compiled TEMPLATE: every
  // constructor slot (and codeSepIndex slot) is a 1-byte OP_0 placeholder, and
  // a stateful contract's state section is not part of it. Comparing the
  // on-chain script with the template directly reported every parameterised
  // deployment as a MISMATCH, while a `startsWith` "partial match" accepted
  // the template followed by ANY bytes, i.e. a different contract.
  //
  // Instead, read the constructor args (and state) back out of the on-chain
  // script, rebuild the locking script from the template with those values
  // exactly as the SDK builds it at deploy time, and require the WHOLE
  // on-chain script to equal the rebuilt one byte for byte. A value that
  // cannot be decoded as its declared type, or does not re-encode to the
  // same bytes, is a MISMATCH.
  let decoded: DecodedScript;
  try {
    decoded = decodeOnChainScript(artifact, onChainScript);
  } catch (err) {
    console.log('Verification result: MISMATCH');
    console.log('  The on-chain locking script could not be decoded against the artifact:');
    console.log(`  ${escapeForTerminal((err as Error).message, 2000, false)}`);
    process.exitCode = 1;
    return;
  }
  const { extractedArgs, extractedState, inscription } = decoded;

  let expectedScript: string;
  try {
    expectedScript = rebuildLockingScript(artifact, decoded);
  } catch (err) {
    console.log('Verification result: MISMATCH');
    console.log(
      '  The artifact could not be rebuilt with the values read from the on-chain script:',
    );
    console.log(`  ${escapeForTerminal((err as Error).message, 2000, false)}`);
    process.exitCode = 1;
    return;
  }

  if (onChainScript.toLowerCase() === expectedScript) {
    console.log('Verification result: MATCH');
    console.log(
      '  The on-chain locking script is exactly the artifact instantiated with the',
    );
    console.log(
      inscription
        ? '  values below, plus the inscription envelope below (not executed). Check'
        : '  values below. Check that they are the ones you expect.',
    );
    if (inscription) console.log('  that they are the ones you expect.');
    const params = artifact.abi.constructor.params;
    if (params.length > 0) {
      console.log('');
      console.log('  Constructor args:');
      for (const p of params) {
        const shown = Object.prototype.hasOwnProperty.call(extractedArgs, p.name)
          ? formatValue(extractedArgs[p.name])
          : '(not in the locking script)';
        console.log(`    ${p.name}: ${p.type} = ${shown}`);
      }
    }
    if (extractedState) {
      console.log('');
      console.log('  State:');
      for (const field of artifact.stateFields ?? []) {
        console.log(`    [${field.index}] ${field.name}: ${field.type} = ${formatValue(extractedState[field.name])}`);
      }
    }
    if (inscription) {
      console.log('');
      console.log('  Inscription (1sat ordinals envelope in the code part):');
      // F-0157 R1: the content type is attacker-chosen UTF-8 from the chain;
      // printed raw, a newline or an ESC/CSI sequence could forge or erase
      // the lines above. It is the only free text this command prints.
      console.log(`    content type: ${escapeForTerminal(inscription.contentType, 200, true)}`);
      console.log(`    data (${inscription.data.length / 2} bytes): ${truncateHex(inscription.data)}`);
    }
  } else {
    console.log('Verification result: MISMATCH');
    console.log('  The on-chain locking script does NOT match the artifact.');
    console.log('');

    // Show where the scripts first diverge
    const actual = onChainScript.toLowerCase();
    const divergeIndex = findDivergenceIndex(actual, expectedScript);
    console.log(`  First divergence at hex offset: ${divergeIndex}`);
    console.log(
      `    On-chain: ...${actual.slice(Math.max(0, divergeIndex - 8), divergeIndex + 16)}...`,
    );
    console.log(
      `    Expected: ...${expectedScript.slice(Math.max(0, divergeIndex - 8), divergeIndex + 16)}...`,
    );

    process.exitCode = 1;
  }
}

interface DecodedScript {
  extractedArgs: Record<string, unknown>;
  extractedState: Record<string, unknown> | null;
  inscription: Inscription | null;
}

/**
 * F-0157: read the constructor args, the state (stateful contracts) and any
 * inscription envelope out of the on-chain script. Throws when the script
 * cannot be decoded against the artifact.
 */
function decodeOnChainScript(artifact: RunarArtifact, onChainScript: string): DecodedScript {
  if (!isHexBytes(onChainScript)) {
    throw new Error('the on-chain script is not an even-length hex string');
  }
  const scriptHex = onChainScript.toLowerCase();
  const stateful = !!artifact.stateFields && artifact.stateFields.length > 0;

  const extractedArgs = extractConstructorArgs(artifact, scriptHex);

  let extractedState: Record<string, unknown> | null = null;
  if (stateful) {
    extractedState = extractStateFromScript(artifact, scriptHex);
    if (extractedState === null) {
      throw new Error(
        `${artifact.contractName} is stateful but the script has no state section (OP_RETURN)`,
      );
    }
  }

  const opReturn = stateful ? findLastOpReturn(scriptHex) : -1;
  const codeHex = opReturn === -1 ? scriptHex : scriptHex.slice(0, opReturn);
  const inscription = parseInscriptionEnvelope(codeHex);

  return { extractedArgs, extractedState, inscription };
}

/**
 * F-0157: rebuild the locking script the SDK would deploy for `artifact` with
 * the decoded values. The rebuild starts from the artifact TEMPLATE (a fresh
 * `RunarContract`), not from the on-chain code part, so equality with the
 * on-chain script is a real check.
 *
 * A constructor param with no slot is not spliced into the code part, and any
 * state it seeds is overwritten by `setState(extractedState)`, so its value
 * cannot change the rebuilt bytes. It still has to be a value the constructor
 * accepts for its declared type (byte-string types are width-checked), so it
 * gets a type-shaped placeholder.
 */
function rebuildLockingScript(artifact: RunarArtifact, decoded: DecodedScript): string {
  const params = artifact.abi.constructor.params;
  const args = params.map((p, i) => {
    if (Object.prototype.hasOwnProperty.call(decoded.extractedArgs, p.name)) return decoded.extractedArgs[p.name];
    // F-0157 R2: an unslotted param that seeds a state field takes that
    // field's on-chain value, matched the way the SDK constructor seeds state
    // from args: the field whose `ctorParamIndex` is this param's position
    // (F-0182; neither the name nor `index` identifies it). The constructor
    // validates such a value (a post-quantum key must have its scheme's
    // length), so a type placeholder is not enough; setState below still
    // overwrites it.
    const state = decoded.extractedState;
    if (state) {
      const seeded = (artifact.stateFields ?? []).find(
        (f) => (f as { ctorParamIndex?: number }).ctorParamIndex === i,
      );
      if (seeded && Object.prototype.hasOwnProperty.call(state, seeded.name)) return state[seeded.name];
    }
    return placeholderFor(p.type);
  });

  const rebuilt = new RunarContract(artifact, args);
  if (decoded.inscription) rebuilt.withInscription(decoded.inscription);
  if (decoded.extractedState) rebuilt.setState(decoded.extractedState);

  return rebuilt.getLockingScript().toLowerCase();
}

/**
 * A value of ABI type `type` that the `RunarContract` constructor accepts:
 * 0n for Script numbers, false for booleans, a zero-filled hex string of the
 * SDK's fixed width (`STATE_FIELD_WIDTHS`) for fixed-width byte types and ''
 * for variable-width ones; a `FixedArray<T, N>` gets N placeholders of T.
 */
function placeholderFor(type: string): unknown {
  const t = type.trim();
  if (t.startsWith('FixedArray<') && t.endsWith('>')) {
    const inner = t.slice('FixedArray<'.length, -1);
    let depth = 0;
    for (let i = inner.length - 1; i >= 0; i--) {
      const ch = inner[i]!;
      if (ch === '>') depth++;
      else if (ch === '<') depth--;
      else if (ch === ',' && depth === 0) {
        const n = Number(inner.slice(i + 1).trim());
        const elem = inner.slice(0, i);
        return Array.from({ length: Number.isInteger(n) && n >= 0 ? n : 0 }, () => placeholderFor(elem));
      }
    }
  }
  switch (abiValueEncoding(t)) {
    case 'scriptnum':
      return 0n;
    case 'bool':
      return false;
    default: {
      const width = STATE_FIELD_WIDTHS[t];
      return width?.encoding === 'raw' ? '00'.repeat(width.size) : '';
    }
  }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function truncateHex(hex: string, maxLen: number = 60): string {
  if (hex.length <= maxLen) return hex;
  return hex.slice(0, maxLen / 2) + '...' + hex.slice(-maxLen / 2);
}

/**
 * F-0157 R1: render untrusted text for a terminal. Every code unit outside
 * printable ASCII (C0/C1 controls, DEL, ESC, line/paragraph separators, bidi
 * overrides, any other non-ASCII) is written as a \uXXXX escape, so nothing
 * from the chain can move the cursor, start a new line or reorder text.
 * `quote` wraps the result in JSON quotes; text past `max` code units is cut
 * with a marker giving the full length.
 */
function escapeForTerminal(text: string, max: number, quote: boolean): string {
  const cut = text.length > max;
  const body = cut ? text.slice(0, max) : text;
  let out = quote ? JSON.stringify(body) : body;
  out = out.replace(/[^\x20-\x7e]/g, (ch) => '\\u' + ch.charCodeAt(0).toString(16).padStart(4, '0'));
  return cut ? `${out}... (truncated, ${text.length} chars)` : out;
}

function isHexBytes(hex: string): boolean {
  return hex.length % 2 === 0 && /^[0-9a-fA-F]*$/.test(hex);
}

function formatValue(v: unknown): string {
  if (typeof v === 'bigint') return `${v}n`;
  if (typeof v === 'string') return v === '' ? "''" : v;
  if (Array.isArray(v)) return `[${v.map(formatValue).join(', ')}]`;
  return JSON.stringify(v, (_k, x) => (typeof x === 'bigint' ? `${x}n` : x));
}

function findDivergenceIndex(a: string, b: string): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    if (a[i] !== b[i]) return i;
  }
  return len;
}
