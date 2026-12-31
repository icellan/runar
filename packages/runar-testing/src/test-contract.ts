import { readFileSync } from 'node:fs';
import type { ContractNode, RunarArtifact, TypeNode } from 'runar-ir-schema';
import { compile, expandFixedArrays } from 'runar-compiler';
import { RunarInterpreter } from './interpreter/index.js';
import type { RunarValue, InterpreterResult } from './interpreter/index.js';
import { bytesToHex } from './vm/utils.js';
import { executeContractCall, ScriptNotExecutedError } from './oracle/contract-call-execution.js';
import type { CallOutput, ContractCallSpec, ScriptVerdict } from './oracle/contract-call-execution.js';

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

export interface TestCallResult {
  success: boolean;
  error?: string;
  /** The interpreter could not run the call: `success: false` is not a verdict. */
  notModelled?: boolean;
  outputs: OutputSnapshot[];
  /** What the compiled script said. Absent only for an `interpreterOnly` call. */
  script?: ScriptVerdict;
}

export interface TestCallOptions {
  /** One-shot witness bytes, keyed by the auto-injected parameter name. */
  witness?: Record<string, Uint8Array>;
  /**
   * Do NOT run the compiled script for this call, and say why. The result then
   * says nothing about the contract that would be deployed.
   */
  interpreterOnly?: string;
}

/** The interpreter and the compiled script disagree about a call (F-0214). */
export class ScriptDisagreementError extends Error {
  constructor(
    message: string,
    readonly interpreter: { success: boolean; error?: string },
    readonly script: ScriptVerdict,
  ) {
    super(message);
    this.name = 'ScriptDisagreementError';
  }
}

export interface OutputSnapshot {
  satoshis: bigint;
  [key: string]: unknown;
}

export interface MockPreimage {
  locktime: bigint;
  amount: bigint;
  version: bigint;
  sequence: bigint;
}

// ---------------------------------------------------------------------------
// Value conversion
// ---------------------------------------------------------------------------

function extractInitializerValue(expr: { kind: string; value?: unknown; op?: string; operand?: { kind: string; value?: unknown } }): unknown {
  switch (expr.kind) {
    case 'bigint_literal': return expr.value as bigint;
    case 'bool_literal': return expr.value as boolean;
    case 'bytestring_literal': return expr.value as string;
    case 'unary_expr':
      if (expr.op === '-' && expr.operand?.kind === 'bigint_literal') {
        return -(expr.operand.value as bigint);
      }
      return undefined;
    default: return undefined;
  }
}

function toRunarValue(val: unknown): RunarValue {
  if (typeof val === 'bigint') return { kind: 'bigint', value: val };
  if (typeof val === 'boolean') return { kind: 'boolean', value: val };
  if (typeof val === 'string') {
    // Hex string -> bytes
    const bytes = new Uint8Array(val.length / 2);
    for (let i = 0; i < val.length; i += 2) {
      bytes[i / 2] = parseInt(val.substring(i, i + 2), 16);
    }
    return { kind: 'bytes', value: bytes };
  }
  if (val instanceof Uint8Array) return { kind: 'bytes', value: val };
  throw new Error(`Cannot convert ${typeof val} to RunarValue`);
}

function fromRunarValue(val: RunarValue): unknown {
  switch (val.kind) {
    case 'bigint': return val.value;
    case 'boolean': return val.value;
    case 'bytes': return bytesToHex(val.value);
    case 'void': return undefined;
  }
}

type InterpreterOutput = { satoshis: RunarValue; stateValues: Record<string, RunarValue> };

/** A RunarValue as the plain value the SDK encodes. */
function plain(val: RunarValue): bigint | boolean | string {
  const v = fromRunarValue(val);
  if (v === undefined) throw new ScriptNotExecutedError('a void value cannot be encoded');
  return v as bigint | boolean | string;
}

function plainRecord(values: Record<string, RunarValue>): Record<string, bigint | boolean | string> {
  return Object.fromEntries(Object.entries(values).map(([k, v]) => [k, plain(v)]));
}

function callOutput(out: InterpreterOutput): CallOutput {
  const satoshis = plain(out.satoshis);
  if (typeof satoshis !== 'bigint') throw new ScriptNotExecutedError('an output amount is not a bigint');
  const { _rawScript, _dataScript, ...state } = out.stateValues;
  if (_rawScript) return { kind: 'raw', satoshis, script: String(plain(_rawScript)) };
  if (_dataScript) return { kind: 'data', satoshis, script: String(plain(_dataScript)) };
  return { kind: 'state', satoshis, state: plainRecord(state) };
}

// ---------------------------------------------------------------------------
// FixedArray shape support
// ---------------------------------------------------------------------------

type FixedArrayShape =
  | { kind: 'scalar' }
  | { kind: 'array'; length: number; element: FixedArrayShape };

function shapeFromType(type: TypeNode): FixedArrayShape {
  if (type.kind === 'fixed_array_type') {
    return { kind: 'array', length: type.length, element: shapeFromType(type.element) };
  }
  return { kind: 'scalar' };
}

function setRunarProp(
  out: Record<string, RunarValue>,
  baseName: string,
  shape: FixedArrayShape | undefined,
  value: unknown,
): void {
  if (!shape || shape.kind === 'scalar') {
    out[baseName] = toRunarValue(value);
    return;
  }
  if (!Array.isArray(value)) {
    throw new Error(`Property '${baseName}' is FixedArray; expected array, got ${typeof value}`);
  }
  if (value.length !== shape.length) {
    throw new Error(`Property '${baseName}' expected ${shape.length} elements, got ${value.length}`);
  }
  for (let i = 0; i < shape.length; i++) {
    setRunarProp(out, `${baseName}__${i}`, shape.element, value[i]);
  }
}

function getRunarProp(
  baseName: string,
  shape: FixedArrayShape | undefined,
  flat: Record<string, RunarValue>,
): unknown {
  if (!shape || shape.kind === 'scalar') {
    const val = flat[baseName];
    return val !== undefined ? fromRunarValue(val) : undefined;
  }
  const arr: unknown[] = [];
  for (let i = 0; i < shape.length; i++) {
    arr.push(getRunarProp(`${baseName}__${i}`, shape.element, flat));
  }
  return arr;
}

// ---------------------------------------------------------------------------
// TestContract
// ---------------------------------------------------------------------------

export class TestContract {
  private readonly contract: ContractNode;
  private readonly interpreter: RunarInterpreter;
  private readonly shapeMap: Map<string, FixedArrayShape>;
  private readonly syntheticLeafPrefixes: string[];
  private readonly initialProps: Record<string, RunarValue>;
  private artifact: RunarArtifact | undefined;

  private constructor(
    contract: ContractNode,
    interpreter: RunarInterpreter,
    shapeMap: Map<string, FixedArrayShape>,
    private readonly source: string,
    private readonly fileName: string | undefined,
  ) {
    this.initialProps = interpreter.getState();
    this.contract = contract;
    this.interpreter = interpreter;
    this.shapeMap = shapeMap;
    this.syntheticLeafPrefixes = Array.from(shapeMap.keys()).map(name => `${name}__`);
    this.interpreter.setContract(contract);
  }

  private isSyntheticLeaf(key: string): boolean {
    return this.syntheticLeafPrefixes.some(prefix => key.startsWith(prefix));
  }

  /**
   * Create a test contract from source code in any supported format.
   *
   * Pass `fileName` with the appropriate extension to select the parser:
   * - `.runar.ts` — TypeScript (default)
   * - `.runar.sol` — Solidity-like
   * - `.runar.move` — Move-style
   */
  static fromSource(source: string, initialState: Record<string, unknown> = {}, fileName?: string): TestContract {

    const result = compile(source, { typecheckOnly: true, fileName });
    if (!result.success || !result.contract) {
      const errors = result.diagnostics
        .filter(d => d.severity === 'error')
        .map(d => d.message)
        .join('\n');
      throw new Error(`Compilation failed:\n${errors}`);
    }

    // Snapshot FixedArray property shapes from the pre-expansion AST.
    // Synthetic leaf names follow the compiler's convention `${name}__${i}`
    // (recursively), see compilers/.../03b-expand-fixed-arrays.ts.
    const shapeMap = new Map<string, FixedArrayShape>();
    for (const prop of result.contract.properties) {
      if (prop.type.kind === 'fixed_array_type') {
        shapeMap.set(prop.name, shapeFromType(prop.type));
      }
    }

    const expanded = expandFixedArrays(result.contract);
    if (expanded.errors.length > 0) {
      throw new Error(
        `FixedArray expansion failed:\n${expanded.errors.map(e => e.message).join('\n')}`,
      );
    }
    const contract = expanded.contract;

    const props: Record<string, RunarValue> = {};

    // Auto-populate initial values from property initializers. After
    // expandFixedArrays, every property is scalar — array literals have
    // already been distributed across the synthetic siblings.
    for (const prop of contract.properties) {
      if (prop.initializer && !(prop.name in initialState)) {
        const val = extractInitializerValue(prop.initializer);
        if (val !== undefined) {
          props[prop.name] = toRunarValue(val);
        }
      }
    }

    for (const [key, value] of Object.entries(initialState)) {
      setRunarProp(props, key, shapeMap.get(key), value);
    }

    const interpreter = new RunarInterpreter(props);
    // Cast through unknown: runar-compiler's ContractNode may have slightly
    // wider type unions than runar-ir-schema's (e.g. "void" PrimitiveTypeName).
    return new TestContract(contract as unknown as ContractNode, interpreter, shapeMap, source, fileName);
  }

  /**
   * Create a test contract from a file path.
   */
  static fromFile(filePath: string, initialState: Record<string, unknown> = {}): TestContract {
    const source = readFileSync(filePath, 'utf8');
    return TestContract.fromSource(source, initialState, filePath);
  }

  /**
   * Call a public method on the contract.
   *
   * The call runs twice: in the interpreter, and as a spend of the compiled
   * locking script on `@bsv/sdk`'s `Spend` (F-0214). If the two disagree the
   * call throws {@link ScriptDisagreementError}. If the script cannot be run it
   * throws {@link ScriptNotExecutedError}. It never returns a verdict that only
   * the interpreter gave, unless the call passes `opts.interpreterOnly`.
   *
   * `args` carries the user-visible method arguments (matching the source
   * signature). Witness values for ANF-level auto-injected params (e.g.
   * `_prevOutScript_<i>`, `_serialisedOutputs`) live in a separate channel
   * — set them via {@link setPrevOutScript} / {@link setSerialisedOutputs}
   * before calling, or pass `opts.witness` here as a one-shot bag of
   * `Uint8Array` values keyed by the auto-injected param name.
   */
  call(
    methodName: string,
    args: Record<string, unknown> = {},
    opts?: TestCallOptions,
  ): TestCallResult {
    if (opts?.interpreterOnly !== undefined && opts.interpreterOnly.trim() === '') {
      throw new Error('TestContract.call: interpreterOnly takes the reason the script is not run');
    }
    this.interpreter.resetOutputs();
    const propsBefore = this.interpreter.getState();

    // `opts.witness` is a one-shot bag: apply it for this call only and put the
    // persistent witness map (setPrevOutScript / setSerialisedOutputs) back.
    const witnessBefore = opts?.witness ? this.interpreter.snapshotWitnessBytes() : undefined;
    if (opts?.witness) {
      this.interpreter.setWitnessBytes(opts.witness);
    }

    const runarArgs: Record<string, RunarValue> = {};
    for (const [key, value] of Object.entries(args)) {
      runarArgs[key] = toRunarValue(value);
    }

    let result: InterpreterResult;
    let script: ScriptVerdict | undefined;
    try {
      result = this.interpreter.executeMethod(this.contract, methodName, runarArgs);
      if (opts?.interpreterOnly === undefined) {
        try {
          script = this.runScript(methodName, runarArgs, propsBefore, result);
        } catch (e) {
          this.interpreter.setState(propsBefore);
          throw e;
        }
      }
    } finally {
      if (witnessBefore) this.interpreter.restoreWitnessBytes(witnessBefore);
    }

    const rawOutputs = this.interpreter.getOutputs();
    const outputs: OutputSnapshot[] = rawOutputs.map(out => {
      const snapshot: OutputSnapshot = {
        satoshis: out.satoshis.kind === 'bigint' ? out.satoshis.value : 0n,
      };
      for (const [topName, shape] of this.shapeMap) {
        snapshot[topName] = getRunarProp(topName, shape, out.stateValues);
      }
      for (const [key, val] of Object.entries(out.stateValues)) {
        if (this.shapeMap.has(key) || this.isSyntheticLeaf(key)) continue;
        snapshot[key] = fromRunarValue(val);
      }
      return snapshot;
    });

    return {
      success: result.success,
      error: result.error,
      ...(result.notModelled ? { notModelled: true } : {}),
      outputs,
      ...(script ? { script } : {}),
    };
  }

  /** Spend the compiled script with this call and compare the verdicts. */
  private runScript(
    methodName: string,
    args: Record<string, RunarValue>,
    propsBefore: Record<string, RunarValue>,
    result: InterpreterResult,
  ): ScriptVerdict {
    const where = `${this.contract.name}.${methodName}`;
    const interpreterSays = `the interpreter ${result.success ? 'accepts' : `rejects (${result.error})`}`;
    let verdict: ScriptVerdict;
    try {
      const after = result.success
        ? { state: this.interpreter.getState(), outputs: this.interpreter.getOutputs(), stoppedBy: undefined }
        : this.interpreter.outcomeIgnoringAsserts(this.contract, methodName, args);
      const spec: ContractCallSpec = {
        contract: this.contract,
        artifact: this.compiled(),
        initialProps: plainRecord(this.initialProps),
        props: plainRecord(propsBefore),
        propsAfter: plainRecord(after.state),
        method: methodName,
        args: plainRecord(args),
        outputs: after.outputs.map(callOutput),
        rejected: !result.success,
        stoppedBy: after.stoppedBy,
        ...this.interpreter.spendContext(),
      };
      verdict = executeContractCall(spec);
    } catch (e) {
      throw new ScriptNotExecutedError(
        `${where}: the compiled script was not run: ${e instanceof Error ? e.message : String(e)}\n` +
          `(${interpreterSays}, which alone proves nothing about the deployed contract)`,
        { cause: e },
      );
    }
    if (verdict.accepted === result.success) return verdict;
    if (!verdict.accepted && verdict.caveats.length > 0) {
      throw new ScriptNotExecutedError(
        `${where}: the compiled script could not be run as the test describes: ${verdict.caveats.join('; ')}\n` +
          `(${interpreterSays}; the script rejects: ${verdict.error?.split('\n')[0]})`,
      );
    }
    throw new ScriptDisagreementError(
      `${where}: ${interpreterSays}, but the compiled script ` +
        (verdict.accepted ? 'ACCEPTS the spend' : `rejects it: ${verdict.error}`),
      { success: result.success, error: result.error },
      verdict,
    );
  }

  /** Compiled on first use: a test that never runs a call needs no script. */
  private compiled(): RunarArtifact {
    if (!this.artifact) {
      const result = compile(this.source, { fileName: this.fileName });
      if (!result.success || !result.artifact) {
        throw new ScriptNotExecutedError(
          `compilation failed: ${result.diagnostics.filter((d) => d.severity === 'error').map((d) => d.message).join('; ')}`,
        );
      }
      this.artifact = result.artifact as unknown as RunarArtifact;
    }
    return this.artifact;
  }

  /**
   * Get the current contract state as plain JavaScript values.
   */
  get state(): Record<string, unknown> {
    const runarState = this.interpreter.getState();
    const result: Record<string, unknown> = {};
    for (const [topName, shape] of this.shapeMap) {
      result[topName] = getRunarProp(topName, shape, runarState);
    }
    for (const [key, val] of Object.entries(runarState)) {
      if (this.shapeMap.has(key) || this.isSyntheticLeaf(key)) continue;
      result[key] = fromRunarValue(val);
    }
    return result;
  }

  /**
   * F-024 (R14): set the value `continuationAmount()` returns — the satoshis
   * the call puts in the next state UTXO (`_newAmount`). Pass `undefined` to
   * go back to the default, the mock preimage's `amount` (an honest
   * continuation that keeps the input value).
   */
  setContinuationAmount(amount: bigint | undefined): void {
    this.interpreter.setContinuationAmount(amount);
  }

  /**
   * Configure mock preimage values for testing time locks, amounts, etc.
   */
  setMockPreimage(overrides: Partial<MockPreimage>): void {
    const converted: Record<string, bigint> = {};
    for (const [k, v] of Object.entries(overrides)) {
      converted[k] = v as bigint;
    }
    this.interpreter.setMockPreimage(converted);
  }

  /**
   * Configure mock preimage byte fields (hashPrevouts, outpoint, etc.).
   */
  setMockPreimageBytes(overrides: Record<string, Uint8Array>): void {
    this.interpreter.setMockPreimageBytes(overrides);
  }

  /**
   * Supply witness bytes for an auto-injected `_prevOutScript_<inputIndex>`
   * parameter — the synthetic ABI slot the compiler adds when the method
   * body calls `extractPrevOutputScript(inputIndex_literal, …)`. The
   * interpreter feeds these bytes into the hash256 check that the
   * intrinsic desugars to.
   */
  setPrevOutScript(inputIndex: bigint | number, bytes: Uint8Array): void {
    this.interpreter.setPrevOutScript(inputIndex, bytes);
  }

  /**
   * Supply witness bytes for the auto-injected `_serialisedOutputs`
   * parameter — the synthetic ABI slot the compiler adds when the method
   * body calls `requireOutputP2PKH(…)`. The interpreter checks
   * hash256(serialisedOutputs) against preimage.hashOutputs and then
   * substring-compares the requested output bytes.
   */
  setSerialisedOutputs(bytes: Uint8Array): void {
    this.interpreter.setSerialisedOutputs(bytes);
  }
}
