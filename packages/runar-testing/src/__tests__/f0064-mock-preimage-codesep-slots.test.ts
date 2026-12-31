/**
 * F-0064 (CL-BUG-239, AG-BUG-051 part) — `mock-preimage.ts` must build the
 * code part the SDK deploys for artifacts that carry `codeSepIndexSlots` and
 * `codePartLenSlots`, and slice the BIP-143 scriptCode at the ADJUSTED
 * OP_CODESEPARATOR offset.
 *
 * Before the fix `buildCodePart` spliced only `constructorSlots`: every
 * `codeSepIndexSlots` OP_0 placeholder stayed OP_0 (the SDK writes the
 * adjusted separator index there), every `codePartLenSlots` 4-byte pin field
 * kept its template value (the SDK writes the deployed code-part length), and
 * the scriptCode was sliced at the raw template separator index. The
 * `lockingScript`, `codePart`, `scriptCode` and preimage it returned were then
 * not those of any deployed contract.
 *
 * Oracles (none of them is mock-preimage itself):
 *   - `RunarContract.getLockingScript()` / `getCodePartHex()` /
 *     `getSubscriptForSigning()` (the SDK deploy + signing path);
 *   - the checked-in golden `conformance/sdk-output/tests/state-covenant/
 *     expected-locking.hex` (all seven SDKs agree on it);
 *   - the real `@bsv/sdk` Spend engine (`validateContractInput`), which runs
 *     the compiled script's own checkPreimage against the BIP-143 sighash of
 *     a real transaction.
 *
 * What this proves (TS `runar-testing`):
 *   - for state-covenant and for a compiled stateful contract with a
 *     variable-length mutable ByteString (codeSepIndexSlots) and a
 *     variable-width readonly ctor arg (codePartLenSlots), the mock locking
 *     script / code part are byte-identical to the SDK's (and to the golden);
 *   - the mock's preimage equals the SDK's BIP-143 preimage for the same real
 *     transaction, and a spend whose unlocking script carries the mock's code
 *     part and preimage is ACCEPTED by the real Spend engine;
 *   - on a hand-built artifact whose constructor slot precedes the
 *     OP_CODESEPARATOR, the mock's scriptCode is sliced at the shifted offset
 *     the SDK signs over.
 * What this does NOT prove:
 *   - the shifted-offset case end to end on a compiled artifact: every
 *     compiled stateful artifact probed (one and two public methods) hoists
 *     its single OP_CODESEPARATOR to byte 1, ahead of every constructor slot,
 *     so the compiler does not emit that shape today; it is covered only by
 *     the hand-built SDK-parity case;
 *   - the other merged findings: BIP-146 NULLFAIL in consensus-spend.ts,
 *     minimal-number / negative-zero handling in interpreter.ts, and the
 *     mock `serializeState` drift (tests-2-076) stay open;
 *   - inscription envelopes (the mock has no inscription input).
 */
import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { compile } from 'runar-compiler';
import { RunarContract, encodePushData, encodeScriptNumber } from 'runar-sdk';
import type { RunarArtifact } from 'runar-ir-schema';
import { LockingScript, Transaction, UnlockingScript } from '@bsv/sdk';
import { buildLockingScript, buildStatefulPreimage } from '../mock-preimage.js';
import { validateContractInput } from '../oracle/real-crypto-execution.js';

const REPO = resolve(__dirname, '../../../..');

// Readonly variable-width ByteString `tag` (codePartLenSlots: the code-part
// length depends on its width) + mutable ByteString `data` (variable-length
// state: codeSepIndexSlots for the runtime state-offset computation).
const TAGGED_SOURCE = `
import { StatefulSmartContract, assert, ByteString, len } from 'runar-lang';
class Tagged extends StatefulSmartContract {
  readonly tag: ByteString;
  data: ByteString;
  count: bigint;
  constructor(tag: ByteString, data: ByteString, count: bigint) {
    super(tag, data, count);
    this.tag = tag;
    this.data = data;
    this.count = count;
  }
  public increment(x: bigint) {
    assert(len(this.tag) > 0n);
    this.count = this.count + x;
    this.data = this.tag;
  }
}`;

function compileTagged(): RunarArtifact {
  const r = compile(TAGGED_SOURCE, { fileName: 'Tagged.runar.ts' });
  expect(r.diagnostics.filter((d) => d.severity === 'error').map((d) => d.message)).toEqual([]);
  return r.artifact as RunarArtifact;
}

/** BIP-143 outpoint: txid in wire order || vout u32 LE. */
function wireOutpoint(txidHex: string, vout: number): string {
  const txidLE = txidHex.match(/.{2}/g)!.reverse().join('');
  const voutLE = (vout >>> 0).toString(16).padStart(8, '0').match(/.{2}/g)!.reverse().join('');
  return txidLE + voutLE;
}

describe('F-0064: mock-preimage honours codeSepIndexSlots / codePartLenSlots', () => {
  it('state-covenant: buildLockingScript equals the SDK locking script and the golden', () => {
    const dir = resolve(REPO, 'conformance/sdk-output/tests/state-covenant');
    const input = JSON.parse(readFileSync(resolve(dir, 'input.json'), 'utf8')) as {
      artifact: RunarArtifact;
      constructorArgs: Array<{ type: string; value: string }>;
    };
    const artifact = input.artifact;
    // Anti-vacuity: the artifact carries both slot kinds.
    expect(artifact.codeSepIndexSlots?.length).toBeGreaterThan(0);
    expect(artifact.codePartLenSlots?.length).toBeGreaterThan(0);

    const ordered = input.constructorArgs.map((a) => (a.type === 'bigint' ? BigInt(a.value) : a.value));
    const named: Record<string, bigint | string> = {};
    artifact.abi.constructor.params.forEach((p, i) => { named[p.name] = ordered[i]!; });
    // Initial state = the ctor args of the same name (what RunarContract does).
    const state: Record<string, bigint | string> = {};
    for (const f of artifact.stateFields ?? []) if (f.name in named) state[f.name] = named[f.name]!;

    const mock = buildLockingScript(artifact, named, state);
    const sdk = new RunarContract(artifact, ordered).getLockingScript();
    const golden = readFileSync(resolve(dir, 'expected-locking.hex'), 'utf8').trim();
    expect(sdk).toBe(golden); // oracle sanity
    expect(mock).toBe(sdk);
  });

  it('compiled Tagged contract: the mock code part / preimage spend on the real Spend engine', () => {
    const artifact = compileTagged();
    expect(artifact.codeSepIndexSlots?.length).toBeGreaterThan(0);
    expect(artifact.codePartLenSlots?.length).toBeGreaterThan(0);

    const tag = 'c0ffee'.repeat(10); // 30 bytes: a non-trivial width
    const data0 = 'aabb';
    const count0 = 7n;
    const x = 5n;
    const SATS = 10_000;

    const contract = new RunarContract(artifact, [tag, data0, count0]);
    const deployed = contract.getLockingScript();

    const constructorArgs = { tag, data: data0, count: count0 };
    const state = { data: data0, count: count0 };
    const newState = { data: tag, count: count0 + x };

    // Code part + locking script agree with the SDK before anything runs.
    expect(buildLockingScript(artifact, constructorArgs, state)).toBe(deployed);

    const sourceTx = new Transaction();
    sourceTx.addInput({
      sourceTXID: '11'.repeat(32),
      sourceOutputIndex: 0,
      unlockingScript: UnlockingScript.fromHex('00'),
      sequence: 0xffffffff,
    });
    sourceTx.addOutput({ lockingScript: LockingScript.fromHex(deployed), satoshis: SATS });

    const mock = buildStatefulPreimage({
      artifact,
      constructorArgs,
      state,
      newState,
      satoshis: BigInt(SATS),
      outpoint: wireOutpoint(sourceTx.id('hex') as string, 0),
    });
    expect(mock.lockingScript).toBe(deployed);
    expect(mock.codePart).toBe(contract.getCodePartHex());
    expect(mock.scriptCode).toBe(contract.getSubscriptForSigning(deployed, 0));

    // The real spending transaction the mock describes: one input, the
    // continuation output, version 1, sequence ffffffff, locktime 0.
    const tx = new Transaction();
    tx.version = 1;
    tx.lockTime = 0;
    tx.addInput({
      sourceTransaction: sourceTx,
      sourceTXID: sourceTx.id('hex') as string,
      sourceOutputIndex: 0,
      unlockingScript: UnlockingScript.fromHex(''),
      sequence: 0xffffffff,
    });
    // Same tag, so same code part; state = newState.
    const next = new RunarContract(artifact, [tag, tag, count0 + x]);
    next.setState({
      _spentOutpointHash: createHash('sha256').update(Buffer.from(wireOutpoint(sourceTx.id('hex') as string, 0), 'hex')).digest('hex'),
    });
    const continuation = next.getLockingScript();
    tx.addOutput({ lockingScript: LockingScript.fromHex(continuation), satoshis: SATS });

    // The mock preimage IS the real BIP-143 preimage of that tx.
    const { preimageHex: sdkPreimage } = contract.computeOpPushTxPreimageWithCodeSep(tx, 0, deployed, SATS, 0);
    expect(mock.preimageHex).toBe(sdkPreimage);

    // Witness layout for a stateful SINGLE-mode method:
    // `_codePart, x, _newAmount, txPreimage`.
    const unlock =
      encodePushData(mock.codePart) +
      encodeScriptNumber(x) +
      encodeScriptNumber(BigInt(SATS)) +
      encodePushData(mock.preimageHex);
    tx.inputs[0]!.unlockingScript = UnlockingScript.fromHex(unlock);
    expect(validateContractInput(tx, 0, sourceTx, 0)).toBe(true);
  });

  it('hand-built artifact: scriptCode is sliced at the separator offset shifted by a preceding ctor slot', () => {
    // template: <OP_0 ctor slot> OP_DROP OP_CODESEPARATOR OP_1
    const artifact = {
      version: 'runar-v1.0.0',
      compilerVersion: 'test',
      contractName: 'Shifted',
      abi: {
        constructor: { params: [{ name: 'k', type: 'ByteString' }] },
        methods: [{ name: 'go', params: [], isPublic: true }],
      },
      script: '0075ab51',
      asm: '',
      constructorSlots: [{ paramIndex: 0, byteOffset: 0 }],
      codeSeparatorIndex: 2,
      codeSeparatorIndices: [2],
      buildTimestamp: '',
    } as unknown as RunarArtifact;
    const k = 'deadbeefcafe';
    const contract = new RunarContract(artifact, [k]);
    const full = contract.getLockingScript();
    const mock = buildStatefulPreimage({ artifact, constructorArgs: { k }, state: {} });
    expect(mock.lockingScript).toBe(full);
    expect(mock.scriptCode).toBe(contract.getSubscriptForSigning(full, 0));
    expect(mock.scriptCode).toBe('51');
  });
});
