/**
 * F-0448 (CL-BUG-292): a call with `CallOptions.outputs` tracked outputs[0] as
 * the next contract UTXO but left `state` at its pre-call value, so the next
 * call was built from a state the chain is no longer at.
 *
 * Proves: after such a call `state` is outputs[0]'s state, and a follow-up call
 * without options builds the successor of that state and passes MockProvider's
 * script validation; prepareCall alone still leaves `state` unchanged.
 * Does NOT prove: that the caller's outputs match what the method emits (the
 * covenant does that), or anything for an artifact without ANF.
 */
import { describe, it, expect } from 'vitest';
import { compile } from 'runar-compiler';
import { RunarContract } from '../contract.js';
import { MockProvider } from '../providers/mock.js';
import { LocalSigner } from '../signers/local.js';
import { buildP2PKHScript } from '../script-utils.js';

const SOURCE = `
class Splitter extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  public split() {
    this.addOutput(1000n, this.count + 1n);
    this.addOutput(1000n, this.count + 100n);
  }
  public inc() { this.count = this.count + 1n; }
}
`;

describe('F-0448 CallOptions.outputs and the tracked state', () => {
  it("state follows outputs[0], and the next call builds on it", async () => {
    const r = compile(SOURCE, { fileName: 'Splitter.runar.ts' });
    if (!r.artifact) throw new Error(`compile failed: ${JSON.stringify(r.diagnostics)}`);
    const signer = new LocalSigner('00'.repeat(31) + '03');
    const provider = new MockProvider();
    const script = buildP2PKHScript(await signer.getPublicKey());
    for (const txid of ['aa', 'bb', 'cc']) {
      provider.addUtxo(await signer.getAddress(), {
        txid: txid.repeat(32), outputIndex: 0, satoshis: 500_000, script,
      });
    }
    const contract = new RunarContract(r.artifact, [5n]);
    await contract.deploy(provider, signer, { satoshis: 5000 });
    const options = {
      outputs: [{ satoshis: 1000, state: { count: 6n } }, { satoshis: 1000, state: { count: 105n } }],
    };

    contract.connect(provider, signer);
    await contract.prepareCall('split', [], options);
    expect(contract.state.count).toBe(5n);

    await contract.call('split', [], provider, signer, options);
    expect(contract.state.count).toBe(6n);

    await contract.call('inc', [], provider, signer);
    expect(contract.state.count).toBe(7n);
    expect(provider.getBroadcastedTxs()).toHaveLength(3);
  });
});
