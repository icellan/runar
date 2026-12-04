/**
 * F-0128: the `@sighash` field-usage rules (`sighash-validate.ts`, issue #123)
 * on the IR (`--ir` / compileFromANF) path.
 *
 * IR input skips 02-validate, so a public method declaring a relaxed
 * `sigHashType` compiled even when it read a preimage field that mode zeroes,
 * or bound outputs that mode does not commit to: SIGHASH_NONE with
 * extractOutputHash or a state continuation, ANYONECANPAY with
 * extractHashPrevouts, SIGHASH_SINGLE with two addOutputs. This re-derives the
 * source rules from the ANF, in the source rule order, and throws the first
 * violation with a diagnostic shared verbatim by all seven tiers.
 *
 * The ANF reading of each source usage, per public method that declares a
 * `sigHashType` (an absent one is the ALL|FORKID default and is never
 * flagged), walking its body at every depth and into each private method a
 * `method_call` reaches:
 *
 *   hashPrevouts read    `call` extractHashPrevouts
 *   hashSequence read    `call` extractHashSequence
 *   hashOutputs read     `call` extractOutputHash / extractOutputs
 *   prevout-script bind  `load_param _prevOutScript_<digits>` — the witness
 *                        extractPrevOutputScript leaves behind (it lowers to
 *                        plain hash/compare bindings)
 *   output assertion     `load_param _serialisedOutputs` — the witness
 *                        requireOutputP2PKH leaves behind
 *   state outputs        `add_output` / `add_raw_output` nodes
 *   data outputs         `add_data_output` nodes
 *                        (both counted in the public method's own body only:
 *                        an output intrinsic reached through a `method_call`
 *                        is refused later by N-055's delegation diagnostic,
 *                        which keeps precedence; the walk still enters the
 *                        helper for every other usage above)
 *   state continuation   a StatefulSmartContract method whose IR shape needs
 *                        one (`irMethodShape`, the N-101 reading)
 *
 * What ANF cannot carry: which bindings the source wrote and which the
 * scaffolding injected. Both continuations and requireOutputP2PKH inject an
 * extractOutputHash read; under NONE the continuation / output rules are the
 * only way that read appears in a source-accepted program, so refusing it
 * refuses nothing the source accepts. A hand-written IR that does what
 * extractPrevOutputScript / requireOutputP2PKH do under another parameter
 * name is not recognised. The source path's single-output SINGLE WARNING has
 * no IR channel and is not raised here.
 */

import type { ANFBinding, ANFMethod, ANFProgram } from '../ir/index.js';
import { BASE_ALL, BASE_NONE, BASE_SINGLE, BASE_TYPE_MASK, FLAG_ANYONECANPAY } from './sighash-directive.js';
import { irMethodShape } from './stateful-scaffold.js';

const PREVOUT_SCRIPT_WITNESS = /^_prevOutScript_[0-9]+$/;

interface Scan {
  hashPrevouts: string[];
  hashSequence: string[];
  hashOutputs: string[];
  prevoutScript: number;
  outputAsserts: number;
  stateOutputs: number;
  dataOutputs: number;
}

function scanMethod(program: ANFProgram, method: ANFMethod): Scan {
  const scan: Scan = {
    hashPrevouts: [], hashSequence: [], hashOutputs: [],
    prevoutScript: 0, outputAsserts: 0, stateOutputs: 0, dataOutputs: 0,
  };
  const privates = new Map(
    program.methods.filter((m) => !m.isPublic && m.name !== 'constructor').map((m) => [m.name, m]),
  );
  const visiting = new Set<string>();
  const walk = (bindings: ANFBinding[], inHelper: boolean): void => {
    for (const b of bindings) {
      const v = b.value;
      switch (v.kind) {
        case 'call':
          if (v.func === 'extractHashPrevouts') scan.hashPrevouts.push(v.func);
          if (v.func === 'extractHashSequence') scan.hashSequence.push(v.func);
          if (v.func === 'extractOutputHash' || v.func === 'extractOutputs') scan.hashOutputs.push(v.func);
          break;
        case 'load_param':
          if (PREVOUT_SCRIPT_WITNESS.test(v.name)) scan.prevoutScript += 1;
          if (v.name === '_serialisedOutputs') scan.outputAsserts += 1;
          break;
        case 'add_output':
        case 'add_raw_output':
          if (!inHelper) scan.stateOutputs += 1;
          break;
        case 'add_data_output':
          if (!inHelper) scan.dataOutputs += 1;
          break;
        case 'method_call': {
          const target = privates.get(v.method);
          if (target && !visiting.has(target.name)) {
            visiting.add(target.name);
            walk(target.body, true);
            visiting.delete(target.name);
          }
          break;
        }
        case 'if':
          walk(v.then, inHelper);
          walk(v.else, inHelper);
          break;
        case 'loop':
          walk(v.body, inHelper);
          break;
        default:
          break;
      }
    }
  };
  walk(method.body, false);
  return scan;
}

/** The first `@sighash` field-usage violation of one method, or null. */
function methodViolation(program: ANFProgram, method: ANFMethod, stateful: boolean): string | null {
  const mode = method.sigHashType;
  if (mode === undefined || mode === null) return null;
  const base = mode & BASE_TYPE_MASK;
  const acp = (mode & FLAG_ANYONECANPAY) !== 0;
  const p = `IR validation: method '${method.name}' declares sigHashType ${mode}`;
  const scan = scanMethod(program, method);
  const needsContinuation = stateful && irMethodShape(program, method).needsChange;

  if (acp) {
    if (scan.hashPrevouts.length > 0) {
      return `${p}: '${scan.hashPrevouts[0]}' reads hashPrevouts, which ANYONECANPAY zeroes; the covenant cannot constrain the input set`;
    }
    if (scan.prevoutScript > 0) {
      return `${p}: 'extractPrevOutputScript' binds a companion input's prevout script, but ANYONECANPAY zeroes hashPrevouts, so the input set is unconstrained`;
    }
  }
  if (!(base === BASE_ALL && !acp) && scan.hashSequence.length > 0) {
    return `${p}: '${scan.hashSequence[0]}' reads hashSequence, which every mode other than SIGHASH_ALL zeroes`;
  }
  if (base === BASE_NONE) {
    if (needsContinuation) {
      return `${p}: the method binds a state continuation through hashOutputs, but NONE commits to no outputs`;
    }
    if (scan.hashOutputs.length > 0) {
      return `${p}: '${scan.hashOutputs[0]}' reads hashOutputs, which NONE zeroes`;
    }
    if (scan.outputAsserts > 0) {
      return `${p}: 'requireOutputP2PKH' asserts an output, but NONE commits to no outputs`;
    }
    if (scan.stateOutputs + scan.dataOutputs > 0) {
      return `${p}: the method emits ${scan.stateOutputs + scan.dataOutputs} output(s), but NONE commits to no outputs`;
    }
  }
  if (base === BASE_SINGLE) {
    if (scan.outputAsserts > 0) {
      return `${p}: 'requireOutputP2PKH' asserts an output at a fixed index, but SINGLE commits only to the output at this input's index`;
    }
    const mutateOnly = needsContinuation && scan.stateOutputs === 0 && scan.dataOutputs === 0;
    const stateOutputs = scan.stateOutputs > 0 ? scan.stateOutputs : needsContinuation ? 1 : 0;
    const committed = stateOutputs + scan.dataOutputs;
    if (!mutateOnly && committed > 1) {
      return `${p}: SINGLE commits only to the output at this input's index, but the method binds ${committed} outputs`;
    }
  }
  return null;
}

/**
 * Throw the first `@sighash` field-usage violation, public methods in
 * declaration order. `parentClass` is the declared or inferred one
 * (`assertIrParentClassRules`).
 */
export function assertIrSighashUsage(program: ANFProgram, parentClass: string): void {
  const stateful = parentClass === 'StatefulSmartContract';
  for (const method of program.methods) {
    if (!method.isPublic || method.name === 'constructor') continue;
    const violation = methodViolation(program, method, stateful);
    if (violation !== null) throw new Error(violation);
  }
}
