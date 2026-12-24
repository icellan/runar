/**
 * F-0158: multi-contract assembly must not append an SDK-injected txPreimage
 * push to the unlock of a STATELESS contract input.
 *
 * Only a stateful contract (non-empty stateFields) carries the hidden
 * `txPreimage` ABI slot the SDK fills after the user args. A stateless
 * method has no such slot: either it takes no preimage at all (P2PKH), or it
 * declares its own user-visible `SigHashPreimage` param, which is resolved IN
 * PLACE (null => the computed preimage, otherwise the caller's value), exactly
 * as `RunarContract.call()` / `prepareCall` do. `unlockForInput` used to
 * append `encodePushData(preimage)` whenever the preimage had not been
 * resolved from a null arg, so:
 *   - a plain stateless input (P2PKH) got one extra stack item on top, which
 *     the script read as its `pubKey` (hash160 mismatch: spend fails);
 *   - a stateless covenant whose caller passed the preimage as a concrete
 *     value got it twice (the extra copy sits where the method reads its
 *     preimage arg / leaves an unclean stack: spend fails).
 *
 * Every assembled input is validated through @bsv/sdk's production Spend
 * interpreter (real ECDSA, real BIP-143, clean-stack) by the default dryRun,
 * and again explicitly via `dryRunMultiContractInput`.
 *
 * What this proves: a stateless input (with and without a SigHashPreimage
 * param, preimage passed as null or as a concrete value) is spendable when
 * assembled next to a stateful continuation input, its unlock is exactly the
 * single-contract `buildUnlockingScript` layout (no trailing preimage), and
 * the fee-sizing skeleton no longer budgets a phantom preimage for it. The
 * stateful input's unlock is unchanged (still ends `<preimage><selector>`).
 *
 * What this does not prove: anything about the stateless Sig subscript /
 * sighash digest choice (F-0204), codeSeparatorIndices indexing (F-0250),
 * zero-mutable StatefulSmartContract inputs (covered by N-411 tests), or
 * broadcast on a real node.
 */

import { describe, it, expect } from 'vitest';
import { compile } from 'runar-compiler';
import { RunarContract, encodePushData } from '../contract.js';
import {
  assembleMultiContractCall,
  buildContractUnlockSkeleton,
  dryRunMultiContractInput,
} from '../multi-contract.js';
import { LocalSigner } from '../signers/local.js';
import { Hash, Utils } from '@bsv/sdk';
import type { RunarArtifact } from 'runar-ir-schema';

const TOKEN_SOURCE = `
import { StatefulSmartContract, assert, checkSig } from 'runar-lang';
import type { PubKey, Sig } from 'runar-lang';

class BumpToken extends StatefulSmartContract {
  owner: PubKey;
  value: bigint;

  constructor(owner: PubKey, value: bigint) {
    super(owner, value);
    this.owner = owner;
    this.value = value;
  }

  public bump(sig: Sig, outputSatoshis: bigint) {
    assert(checkSig(sig, this.owner));
    assert(outputSatoshis >= 1n);
    this.addOutput(outputSatoshis, this.owner, this.value + 1n);
  }

  public freeze(sig: Sig, outputSatoshis: bigint) {
    assert(checkSig(sig, this.owner));
    assert(outputSatoshis >= 1n);
    this.addOutput(outputSatoshis, this.owner, this.value);
  }
}
`;

const P2PKH_SOURCE = `
import { SmartContract, assert, checkSig, hash160 } from 'runar-lang';
import type { PubKey, Sig, Addr } from 'runar-lang';
class P2PKH extends SmartContract {
  readonly pubKeyHash: Addr;
  constructor(pubKeyHash: Addr) { super(pubKeyHash); this.pubKeyHash = pubKeyHash; }
  public unlock(sig: Sig, pubKey: PubKey): void {
    assert(hash160(pubKey) === this.pubKeyHash);
    assert(checkSig(sig, pubKey));
  }
}
`;

// Stateless covenant: the preimage is a USER-VISIBLE param.
const STATELESS_COV_SOURCE = `
import { SmartContract, assert, checkPreimage } from 'runar-lang';
import type { SigHashPreimage } from 'runar-lang';
class StatelessCov extends SmartContract {
  readonly tag: bigint;
  constructor(tag: bigint) { super(tag); this.tag = tag; }
  public spend(x: bigint, txPreimage: SigHashPreimage): void {
    assert(checkPreimage(txPreimage));
    assert(x === this.tag);
  }
}
`;

function compileSource(source: string, fileName: string): RunarArtifact {
  const result = compile(source, { fileName });
  if (!result.artifact) {
    throw new Error(`compile failed for ${fileName}: ${JSON.stringify(result.diagnostics)}`);
  }
  return result.artifact;
}

const tokenArtifact = compileSource(TOKEN_SOURCE, 'BumpToken.runar.ts');
const p2pkhArtifact = compileSource(P2PKH_SOURCE, 'P2PKH.runar.ts');
const covArtifact = compileSource(STATELESS_COV_SOURCE, 'StatelessCov.runar.ts');

const OWNER_KEY = '0000000000000000000000000000000000000000000000000000000000000001';
const ownerSigner = new LocalSigner(OWNER_KEY);
const ownerPub = await ownerSigner.getPublicKey();
const hash160hex = (pubKeyHex: string): string =>
  Utils.toHex(Hash.hash160(Utils.toArray(pubKeyHex, 'hex')));
const changePKH = hash160hex(ownerPub);
const changeScript = '76a914' + changePKH + '88ac';

function makeFixture() {
  const token = new RunarContract(tokenArtifact, [ownerPub, 5n]);
  const p2pkh = new RunarContract(p2pkhArtifact, [changePKH]);
  const cov = new RunarContract(covArtifact, [7n]);
  const tokenUtxo = { txid: 'aa'.repeat(32), outputIndex: 0, satoshis: 5000, script: token.getLockingScript() };
  const p2pkhUtxo = { txid: 'bb'.repeat(32), outputIndex: 1, satoshis: 3000, script: p2pkh.getLockingScript() };
  const covUtxo = { txid: 'cc'.repeat(32), outputIndex: 2, satoshis: 4000, script: cov.getLockingScript() };
  const tokenNext = new RunarContract(tokenArtifact, [ownerPub, 5n]);
  tokenNext.setState({ owner: ownerPub, value: 6n });
  // BumpToken.bump hashes [continuation, P2PKH change]; the stateless inputs
  // commit to nothing about the outputs beyond their own preimage check.
  const outputs = [
    { satoshis: 2000, script: tokenNext.getLockingScript() },
    { satoshis: 1000, script: changeScript },
  ];
  return { token, p2pkh, cov, tokenUtxo, p2pkhUtxo, covUtxo, outputs };
}

type Fx = ReturnType<typeof makeFixture>;

function inputs(f: Fx, covPreimage: string | null) {
  return [
    {
      contract: f.token, method: 'bump', args: [null, 2000n], utxo: f.tokenUtxo,
      signer: ownerSigner, changePKH, changeAmount: 1000n,
    },
    { contract: f.p2pkh, method: 'unlock', args: [null, ownerPub], utxo: f.p2pkhUtxo, signer: ownerSigner },
    { contract: f.cov, method: 'spend', args: [7n, covPreimage], utxo: f.covUtxo },
  ];
}

function expectAllValid(txHex: string, f: Fx) {
  const utxos = [f.tokenUtxo, f.p2pkhUtxo, f.covUtxo];
  utxos.forEach((u, i) => {
    const r = dryRunMultiContractInput(txHex, i, u.script, u.satoshis);
    expect({ input: i, error: r.error, valid: r.valid }).toEqual({ input: i, error: undefined, valid: true });
  });
}

describe('F-0158: assembleMultiContractCall — no SDK preimage push on stateless inputs', () => {
  it('a plain stateless P2PKH input next to a stateful input validates (no trailing preimage)', async () => {
    const f = makeFixture();
    // Default dryRun validates every input; at HEAD input 1 failed here.
    const a = await assembleMultiContractCall(inputs(f, null), f.outputs);
    expectAllValid(a.txHex, f);

    // input 1 unlock is EXACTLY <sig> <pubKey> — the single-contract layout.
    const sigPushLen = parseInt(a.unlocks[1]!.slice(0, 2), 16);
    const sigHex = a.unlocks[1]!.slice(2, 2 + sigPushLen * 2);
    expect(a.unlocks[1]).toBe(f.p2pkh.buildUnlockingScript('unlock', [sigHex, ownerPub]));
    expect(a.unlocks[1]!.endsWith(encodePushData(ownerPub))).toBe(true);

    // The stateful input keeps its SDK-supplied trailing preimage + selector.
    expect(a.unlocks[0]!.endsWith(encodePushData(a.preimages[0]!) + '00')).toBe(true);
  });

  it('a stateless covenant whose SigHashPreimage arg is null gets it IN PLACE, once', async () => {
    const f = makeFixture();
    const a = await assembleMultiContractCall(inputs(f, null), f.outputs);
    expectAllValid(a.txHex, f);
    expect(a.unlocks[2]).toBe(f.cov.buildUnlockingScript('spend', [7n, a.preimages[2]!]));
  });

  it('a stateless covenant whose caller passes the preimage as a CONCRETE value is not given a second copy', async () => {
    const f = makeFixture();
    // BIP-143 preimages never cover unlocking scripts, so the preimage from a
    // first assembly is the correct concrete value for the same tx shape.
    // The P2PKH input is left out so this case isolates the concrete-value
    // path (stateful input 0 + stateless covenant input 1).
    const two = (pre: string | null) => [inputs(f, pre)[0]!, inputs(f, pre)[2]!];
    const first = await assembleMultiContractCall(two(null), f.outputs);
    const pre = first.preimages[1]!;
    const a = await assembleMultiContractCall(two(pre), f.outputs);
    for (const [i, u] of [f.tokenUtxo, f.covUtxo].entries()) {
      const r = dryRunMultiContractInput(a.txHex, i, u.script, u.satoshis);
      expect({ input: i, error: r.error, valid: r.valid }).toEqual({ input: i, error: undefined, valid: true });
    }
    expect(a.unlocks[1]).toBe(f.cov.buildUnlockingScript('spend', [7n, pre]));
    expect(a.unlocks[1]).toBe(first.unlocks[1]);
    // Stateful input byte-identical across both assemblies.
    expect(a.unlocks[0]).toBe(first.unlocks[0]);
  });

  it('the fee-sizing skeleton budgets no phantom preimage for a stateless input', async () => {
    const f = makeFixture();
    const real = await assembleMultiContractCall(inputs(f, null), f.outputs);
    const sk = buildContractUnlockSkeleton(inputs(f, null)[1]!);
    // Upper bound, at most a few bytes above (73-byte Sig placeholder).
    expect(sk.length).toBeGreaterThanOrEqual(real.unlocks[1]!.length / 2);
    expect(sk.length - real.unlocks[1]!.length / 2).toBeLessThanOrEqual(4);
    // Stateful skeleton still includes the preimage placeholder (unchanged).
    const skTok = buildContractUnlockSkeleton(inputs(f, null)[0]!);
    expect(skTok.length).toBeGreaterThanOrEqual(real.unlocks[0]!.length / 2);
  });
});
