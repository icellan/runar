/**
 * F-0214: the script leg of `TestContract.call`.
 *
 * `TestContract` walks the contract's AST. This module runs the same call
 * through the COMPILED locking script on `@bsv/sdk`'s `Spend` (strict
 * consensus rules, see `consensus-spend.ts`), so a test cannot pass on a model
 * the script disagrees with.
 *
 * The locking script, code part, subscripts and state serialisation are the
 * SDK's own (`RunarContract`, what a deploy produces). `RunarContract.call` is
 * not used: it is async, and it refuses a call its interpreter rejects, which
 * is the direction where a script that accepts loses funds.
 *
 * The spending transaction is the one the test describes:
 *   - nVersion / nLockTime / nSequence / amount / outpoint are the
 *     `setMockPreimage*` values;
 *   - the outputs are the ones the interpreter derived. For a rejected call they
 *     are what the method body would have built with its asserts ignored. If
 *     those are not the outputs the script wants, a script that lost its guard
 *     would be refused for them instead. That refusal is not a verdict: see
 *     `refusedOutputsOnly`;
 *   - `hashPrevouts`, `hashSequence` and `outputHash` are DIGESTS in the
 *     TestContract API, so there may be no list of inputs or outputs behind
 *     them. The engine is given the digest itself (its `sigHashCache`). The
 *     verdict is about the script under that preimage; whether a transaction
 *     with that digest exists is not checked;
 *   - a `Sig` argument made by `signTestMessage` (or a `TEST_KEYS` testSig) is
 *     replaced by the same key's signature over this transaction. Any other
 *     signature is pushed as given;
 *   - a `SigHashPreimage` parameter gets this transaction's preimage.
 * The last two put bytes in the script that the interpreter did not see. That is
 * sound only while the contract does nothing but verify them, so a contract that
 * also hashes or signs those bytes is refused, not run.
 */
import {
  LockingScript,
  UnlockingScript,
  PrivateKey,
  Hash,
  ScriptEvaluationError,
  TransactionSignature,
} from '@bsv/sdk';
import { RunarContract, encodeArg, encodePushData } from 'runar-sdk';
import type { ContractNode, Expression, RunarArtifact } from 'runar-ir-schema';
import { newConsensusSpend, CONSENSUS_TX_VERSION } from '../consensus-spend.js';
import { onlyReaches } from '../interpreter/param-use.js';
import { privKeyOfTestSignature } from '../crypto/ecdsa.js';
import { bytesToHex } from '../vm/utils.js';

type Plain = bigint | boolean | string;

/** One output the call builds, in source order within its kind. */
export type CallOutput =
  | { kind: 'state'; satoshis: bigint; state: Record<string, Plain> }
  | { kind: 'raw' | 'data'; satoshis: bigint; script: string };

export interface ContractCallSpec {
  contract: ContractNode;
  artifact: RunarArtifact;
  /** Property values the contract was created with, by property name. */
  initialProps: Record<string, Plain>;
  /** Property values before this call. */
  props: Record<string, Plain>;
  /** Property values after the method body, for the default continuation. */
  propsAfter: Record<string, Plain>;
  method: string;
  args: Record<string, Plain>;
  /** Outputs the method body declared (`addOutput` / `addRawOutput` / `addDataOutput`). */
  outputs: CallOutput[];
  preimage: { locktime: bigint; amount: bigint; version: bigint; sequence: bigint };
  preimageBytes: Record<string, Uint8Array>;
  continuationAmount: bigint;
  /** `_prevOutScript_<i>` / `_serialisedOutputs`. */
  witness: Record<string, Uint8Array>;
  /** The interpreter rejected the call: `outputs` / `propsAfter` are what the
   *  body would have built with its asserts ignored. */
  rejected: boolean;
  /** Why that run stopped before the end of the body, if it did. */
  stoppedBy?: string;
}

export interface ScriptVerdict {
  accepted: boolean;
  /** The engine's rejection message. */
  error?: string;
  /**
   * What the script did not get as the test meant it: a signature no registered
   * test key made, or outputs that cannot exist. A rejection may be due to these
   * and not to the rule the test is about.
   */
  caveats: string[];
  lockingHex: string;
  unlockingHex: string;
}

/** The compiled script could not be run for this call, so nothing is known about it. */
export class ScriptNotExecutedError extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = 'ScriptNotExecutedError';
  }
}

const ALL_FORKID = 0x41;
/** Hex offset of the CompactSize-prefixed scriptCode in a BIP-143 preimage (4 + 32 + 32 + 36 bytes). */
const PREIMAGE_SCRIPT_CODE_AT = 104 * 2;
/** Hex length of what follows it: amount, nSequence, hashOutputs, nLockTime, type (8 + 4 + 32 + 4 + 4 bytes). */
const PREIMAGE_TAIL = 52 * 2;
const SPENT_OUTPOINT_FIELD = '_spentOutpointHash';

function uint32(value: bigint, field: string): number {
  if (value < 0n || value > 0xffffffffn) {
    throw new ScriptNotExecutedError(`mock preimage ${field} ${value} is not a uint32, no transaction can carry it`);
  }
  return Number(value);
}

function satoshis(value: bigint, what: string): number {
  if (value < 0n || value > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new ScriptNotExecutedError(`${what} of ${value} satoshis cannot be put in a transaction`);
  }
  return Number(value);
}

const isVerifier = (name: string): boolean =>
  name === 'checkSig' || name === 'checkMultiSig' || name === 'checkPreimage' || name.startsWith('extract');

/**
 * May `method`, itself or through a helper, read the digest of the outputs? Yes
 * if it names a built-in that does, or uses the preimage outside `extract*`.
 */
function readsOutputs(contract: ContractNode, method: string): boolean {
  const OUTPUT_READERS = ['extractOutputHash', 'extractOutputs', 'requireOutputP2PKH'];
  const visit = (node: unknown): boolean => {
    if (Array.isArray(node)) return node.some(visit);
    if (typeof node !== 'object' || node === null) return false;
    const e = node as Expression;
    if (e.kind === 'property_access') return e.property === 'txPreimage';
    if (e.kind === 'call_expr' && e.callee.kind === 'identifier') {
      if (OUTPUT_READERS.includes(e.callee.name)) return true;
      if (e.callee.name.startsWith('extract')) return e.args.some((x) => x.kind !== 'property_access' && visit(x));
    }
    return Object.values(node).some(visit);
  };
  return contract.methods.some((m) => (m.name === method || m.visibility === 'private') && visit(m.body));
}

/**
 * May the script have refused only the outputs it was offered, and not the call?
 *
 * The compiler puts the output check last in every method that has outputs, and
 * every guard before it aborts at its own opcode. So a script that ran to its
 * end enforced no guard, and refused the outputs. An abort before that does not
 * depend on them, unless the method reads the output digest itself: then it
 * proves something only if the body finished and the outputs are its own.
 */
function refusedOutputsOnly(
  spec: ContractCallSpec,
  e: ScriptEvaluationError,
  lockingScript: LockingScript,
  wrongOutputs: boolean,
): boolean {
  if (e.context === 'LockingScript' && e.programCounter >= lockingScript.chunks.length) return true;
  return (
    wrongOutputs &&
    spec.preimageBytes['outputHash'] === undefined &&
    readsOutputs(spec.contract, spec.method)
  );
}

/** Build the spend `spec` describes and run it. Throws {@link ScriptNotExecutedError} when it cannot be built. */
export function executeContractCall(spec: ContractCallSpec): ScriptVerdict {
  try {
    return execute(spec);
  } catch (e) {
    if (e instanceof ScriptNotExecutedError) throw e;
    // Never a verdict: the engine reports a rejection as ScriptEvaluationError,
    // handled in `execute`. Everything else is the harness or the SDK.
    throw new ScriptNotExecutedError(e instanceof Error ? e.message : String(e), { cause: e });
  }
}

function execute(spec: ContractCallSpec): ScriptVerdict {
  const { artifact } = spec;
  const publicMethods = artifact.abi.methods.filter((m) => m.isPublic);
  const methodIndex = publicMethods.findIndex((m) => m.name === spec.method);
  const method = publicMethods[methodIndex];
  if (!method) throw new ScriptNotExecutedError(`no public method '${spec.method}' in ${artifact.contractName}`);

  if (spec.preimage.version !== BigInt(CONSENSUS_TX_VERSION)) {
    throw new ScriptNotExecutedError(
      `mock preimage version ${spec.preimage.version}: only a version ${CONSENSUS_TX_VERSION} transaction is run under the strict consensus rules`,
    );
  }

  // --- The contract as deployed, holding the state before the call ---------
  const ctorArgs = artifact.abi.constructor.params.map((p) => {
    const value = spec.initialProps[p.name];
    if (value === undefined) {
      throw new ScriptNotExecutedError(`no value for constructor parameter '${p.name}', so there is no locking script`);
    }
    return value;
  });
  const contract = new RunarContract(artifact, ctorArgs);
  const stateNames = (artifact.stateFields ?? []).flatMap((f) => f.fixedArray?.syntheticNames ?? [f.name]);
  const settable = new Set([...stateNames, ...artifact.abi.constructor.params.map((p) => p.name)]);
  for (const prop of artifact.anf?.properties ?? []) {
    // A readonly property with an initializer is a constant in the script.
    if (settable.has(prop.name) || prop.initialValue === undefined) continue;
    const given = spec.initialProps[prop.name];
    if (given !== undefined && String(given) !== String(prop.initialValue)) {
      throw new ScriptNotExecutedError(
        `'${prop.name}' is ${String(prop.initialValue)} in the compiled script, the test gave ${String(given)}`,
      );
    }
  }
  const stateOf = (props: Record<string, Plain>) =>
    Object.fromEntries(stateNames.filter((n) => props[n] !== undefined).map((n) => [n, props[n]!]));
  contract.setState(stateOf(spec.props));
  const lockingHex = contract.getLockingScript();

  // --- The transaction -----------------------------------------------------
  // Copied: `slice` of a caller's Buffer is a view into its memory.
  const outpoint = Uint8Array.from(spec.preimageBytes['outpoint'] ?? new Uint8Array(36));
  if (outpoint.length !== 36) {
    throw new ScriptNotExecutedError(`mock preimage outpoint is ${outpoint.length} bytes, not 36`);
  }
  const outpointBinding = stateNames.includes(SPENT_OUTPOINT_FIELD)
    ? { [SPENT_OUTPOINT_FIELD]: bytesToHex(new Uint8Array(Hash.sha256(Array.from(outpoint)))) }
    : {};
  const continuation = (state: Record<string, Plain>): string => {
    contract.setState({ ...stateOf(spec.props), ...stateOf(state), ...outpointBinding });
    return contract.getLockingScript();
  };
  const caveats: string[] = [];
  /** Why the offered outputs may not be the ones the body would build. */
  let wrongOutputs = spec.stoppedBy && `the interpreter stopped before the end of the method: ${spec.stoppedBy}`;
  let outputs: { satoshis: number; lockingScript: LockingScript }[] = [];
  try {
    const built = spec.outputs.map((o) => ({
      kind: o.kind,
      satoshis: satoshis(o.satoshis, 'an output'),
      script: o.kind === 'state' ? continuation(o.state) : o.script,
    }));
    const contractOutputs = built.filter((o) => o.kind !== 'data');
    if (stateNames.length > 0 && contractOutputs.length === 0 && method.isTerminal !== true) {
      contractOutputs.push({
        kind: 'state',
        satoshis: satoshis(spec.continuationAmount, 'the continuation output'),
        script: continuation(spec.propsAfter),
      });
    }
    // Data outputs follow every contract output, whatever the source order.
    outputs = [...contractOutputs, ...built.filter((o) => o.kind === 'data')].map((o) => ({
      satoshis: o.satoshis,
      lockingScript: LockingScript.fromHex(o.script),
    }));
  } catch (e) {
    // A rejected call may be rejected BECAUSE its outputs cannot exist. The
    // script must still refuse the spend, so run it without outputs.
    if (!spec.rejected) throw e;
    const why = `the outputs of the rejected call cannot be built (${e instanceof Error ? e.message : String(e)})`;
    caveats.push(why);
    wrongOutputs = why;
  }

  // The same digests the interpreter's extract* builtins read, zeros when unset.
  const digest = (field: string): number[] => {
    const bytes = spec.preimageBytes[field] ?? new Uint8Array(32);
    if (bytes.length !== 32) throw new ScriptNotExecutedError(`mock preimage ${field} is ${bytes.length} bytes, not 32`);
    return Array.from(bytes);
  };
  const sigHashCache: NonNullable<Parameters<typeof newConsensusSpend>[0]['sigHashCache']> = {
    hashPrevouts: digest('hashPrevouts'),
    hashSequence: digest('hashSequence'),
    hashOutputsSingle: new Map(),
  };
  if (spec.preimageBytes['outputHash'] !== undefined || outputs.length === 0) {
    sigHashCache.hashOutputsAll = digest('outputHash');
    sigHashCache.hashOutputsSingle!.set(0, digest('outputHash'));
  }
  const context = {
    sourceTXID: bytesToHex(outpoint.slice(0, 32).reverse()),
    sourceOutputIndex: new DataView(outpoint.slice(32).buffer).getUint32(0, true),
    sourceSatoshis: satoshis(spec.preimage.amount, 'the spent output'),
    transactionVersion: CONSENSUS_TX_VERSION,
    inputIndex: 0,
    inputSequence: uint32(spec.preimage.sequence, 'sequence'),
    lockTime: uint32(spec.preimage.locktime, 'locktime'),
    otherInputs: [],
    outputs,
  };
  if (outputs.length === 0 && spec.preimageBytes['outputHash'] !== undefined) {
    // SIGHASH_SINGLE reads the digest only when there is an output at index 0.
    context.outputs.push({ satoshis: 0, lockingScript: new LockingScript() });
  }
  const preimageFor = (subscript: string, scope: number): Uint8Array =>
    Uint8Array.from(
      TransactionSignature.formatBytes({
        ...context,
        subscript: LockingScript.fromHex(subscript),
        scope,
        cache: sigHashCache,
      }),
    );

  // --- The unlocking script, in ABI order (see RunarContract.finalizeCall) --
  const substituted = (param: string, what: string): void => {
    if (!onlyReaches(spec.contract, spec.method, param, isVerifier)) {
      throw new ScriptNotExecutedError(
        `'${param}' has to be replaced by ${what}, and the contract also uses its bytes for something else, ` +
          'so the interpreter and the script cannot be given the same call',
      );
    }
  };
  let unlockingHex = contract.buildStatefulPrefix('', method.usesCodePart === true);
  method.params.forEach((param, i) => {
    const given = spec.args[param.name];
    if (param.type === 'SigHashPreimage') {
      const subscript = contract.covenantSubscript(lockingHex, methodIndex, [i]);
      const real = bytesToHex(preimageFor(subscript, method.sigHashType ?? ALL_FORKID));
      if (given !== undefined && given !== real) substituted(param.name, "this transaction's preimage");
      const scriptCode = spec.preimageBytes['scriptCode'];
      if (scriptCode !== undefined && bytesToHex(scriptCode) !== real.slice(PREIMAGE_SCRIPT_CODE_AT, -PREIMAGE_TAIL)) {
        throw new ScriptNotExecutedError("the mock preimage scriptCode is not this contract's own script, so no spend of it has that preimage");
      }
      unlockingHex += encodePushData(real);
      return;
    }
    if (given !== undefined) {
      if (param.type === 'Sig' && typeof given === 'string' && given !== '') {
        const signer = privKeyOfTestSignature(given);
        if (!signer) {
          caveats.push(`'${param.name}' is not a signature signTestMessage() or TEST_KEYS made, so it was not re-signed`);
        } else {
          substituted(param.name, "the same key's signature over this transaction");
          const scope = signer.sigHashType ?? ALL_FORKID;
          const subscript = contract.getSubscriptForSigning(lockingHex, methodIndex, [i], i);
          const sig = PrivateKey.fromHex(signer.privKey).sign(Hash.sha256(Array.from(preimageFor(subscript, scope))));
          unlockingHex += encodePushData(
            bytesToHex(Uint8Array.from(new TransactionSignature(sig.r, sig.s, scope).toChecksigFormat())),
          );
          return;
        }
      }
      unlockingHex += encodeArg(given);
      return;
    }
    switch (param.name) {
      case '_changePKH': // no change output
        unlockingHex += encodePushData('00'.repeat(20));
        return;
      case '_changeAmount':
        unlockingHex += encodeArg(0n);
        return;
      case '_newAmount':
        unlockingHex += encodeArg(spec.continuationAmount);
        return;
    }
    if (param.name === '_serialisedOutputs' || param.name.startsWith('_prevOutScript_')) {
      unlockingHex += encodePushData(bytesToHex(spec.witness[param.name] ?? new Uint8Array(0)));
      return;
    }
    throw new ScriptNotExecutedError(`no value for parameter '${param.name}' of '${spec.method}'`);
  });
  if (publicMethods.length > 1) unlockingHex += encodeArg(BigInt(methodIndex));

  const lockingScript = LockingScript.fromHex(lockingHex);
  const spend = newConsensusSpend({
    ...context,
    lockingScript,
    unlockingScript: UnlockingScript.fromHex(unlockingHex),
    sigHashCache,
  });
  try {
    return { accepted: spend.validate(), caveats, lockingHex, unlockingHex };
  } catch (e) {
    if (!(e instanceof ScriptEvaluationError)) throw e;
    const hasOutputs = stateNames.length > 0 && method.isTerminal !== true;
    if (spec.rejected && hasOutputs && refusedOutputsOnly(spec, e, lockingScript, wrongOutputs !== undefined)) {
      throw new ScriptNotExecutedError(
        `the script refused the outputs it was offered, so it did not show that it refuses the call` +
          (wrongOutputs === undefined ? '' : `; the outputs may be wrong: ${wrongOutputs}`),
      );
    }
    return { accepted: false, error: e.message, caveats, lockingHex, unlockingHex };
  }
}
