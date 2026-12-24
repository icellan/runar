/**
 * F-0314: docs/integration-guide.md still taught the pre-BUG-100 stateful
 * unlocking script `<sig> <preimage> [method args] [method index]`, with a
 * hand-signed OP_PUSH_TX signature, and its Go "local verification" snippet
 * ran the interpreter without the Chronicle policy.
 *
 * Since BUG-100 the OP_PUSH_TX signature is derived on-chain from the preimage
 * and the spender supplies none (spec/abi.md section 7.4): the unlocking
 * script is `[_codePart] <declared params> <txPreimage> [method selector]`,
 * and an unlocking script that still pushes a `<sig>` has one item too many.
 * Stateful scripts also embed OP_2MUL, which the Go interpreter only accepts
 * with `interpreter.WithAfterChronicle()` (what packages/runar-go/script_vm.go
 * does).
 *
 * Proves: the guide no longer carries the old layout or the hand-signing
 * steps, states the current layout, and its Go verifier snippet opts into
 * Chronicle; and the compiled Counter ABI the guide describes really is
 * `[_newAmount, txPreimage]` with `usesCodePart` and no `_opPushTxSig`.
 * Does not prove: that the prose layout is complete for every stateful method
 * (change params, intent witnesses) or that the Go snippet runs end to end.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compile } from '../packages/runar-compiler/src/index.js';
import { RunarContract, MockProvider } from '../packages/runar-sdk/src/index.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');
const guide = read('docs/integration-guide.md');

describe('F-0314: docs/integration-guide.md stateful unlocking layout', () => {
  it('no longer teaches the pre-BUG-100 <sig> <preimage> layout', () => {
    expect(guide).not.toMatch(/<sig> <preimage>/);
    expect(guide).not.toMatch(/\/\/ 4\. Sign the preimage/);
    expect(guide).not.toMatch(/OP_PUSH_TX uses a well-known key/);
    expect(guide).not.toMatch(/OP_PUSH_TX: compute preimage and sign/);
  });

  it('states the current layout and points at spec/abi.md', () => {
    expect(guide).toMatch(/\[_codePart\] <declared parameters> <txPreimage> \[method selector\]/);
    expect(guide).toMatch(/spec\/abi\.md/);
    expect(guide).toMatch(/derived on-chain/);
  });

  it("the Go local-verification snippet opts into the Chronicle policy", () => {
    const at = guide.indexOf('### Script Execution (Local Verification)');
    expect(at).toBeGreaterThan(-1);
    const sec = guide.slice(at, guide.indexOf('\n---', at));
    expect(sec).toMatch(/interpreter\.WithAfterChronicle\(\)/);
    expect(read('packages/runar-go/script_vm.go')).toMatch(/interpreter\.WithAfterChronicle\(\)/);
  });

  it('a compiled stateful Counter has [_newAmount, txPreimage], usesCodePart and no _opPushTxSig', () => {
    const art: any = (compile(read('examples/ts/stateful-counter/Counter.runar.ts'), {
      fileName: 'Counter.runar.ts',
    } as any) as any).artifact;
    const m = art.abi.methods.find((x: any) => x.name === 'increment');
    expect(m.params.map((p: any) => p.name)).toEqual(['_newAmount', 'txPreimage']);
    expect(m.usesCodePart).toBe(true);
    expect(JSON.stringify(art.abi)).not.toContain('_opPushTxSig');
  });

  // Review follow-up: the `contract` in the stateful-call snippets was built
  // and deployed by hand with raw @bsv/sdk / go-sdk, and a RunarContract that
  // never learns its UTXO throws "contract is not deployed" on call().
  it('the TypeScript and Go call snippets first reconnect the contract with fromTxId', () => {
    const ts = guide.slice(guide.indexOf('### Call a Stateful Method (State Transition)'));
    const tsCall = ts.indexOf("contract.call('increment'");
    const tsConnect = ts.indexOf('RunarContract.fromTxId(artifact, ');
    expect(tsConnect, 'TS fromTxId missing').toBeGreaterThan(-1);
    expect(tsConnect).toBeLessThan(tsCall);

    const go = guide.slice(guide.indexOf('### Call a Stateful Method\n'));
    const goCall = go.indexOf('contract.Call("increment"');
    const goConnect = go.indexOf('runar.FromTxId(&artifact, ');
    expect(goConnect, 'Go FromTxId missing').toBeGreaterThan(-1);
    expect(goConnect).toBeLessThan(goCall);
    expect(guide).toMatch(/must come from `deploy\(\)` \/ `fromTxId\(\)`/);
  });

  it('the SDK really refuses call() on a contract that is not deployed or reconnected', async () => {
    const art: any = (compile(read('examples/ts/p2pkh/P2PKH.runar.ts'), {
      fileName: 'P2PKH.runar.ts',
    } as any) as any).artifact;
    const c = new RunarContract(art, ['11'.repeat(20)]);
    await expect(c.call('unlock', ['aa', 'bb'], new MockProvider(), {} as any)).rejects.toThrow(
      /not deployed/,
    );
    expect(typeof RunarContract.fromTxId).toBe('function');
    expect(RunarContract.fromTxId.length).toBe(4);
    const goSdk = read('packages/runar-go/sdk_contract.go');
    expect(goSdk).toMatch(/func FromTxId\(\s*artifact \*RunarArtifact,\s*txid string,\s*outputIndex int,\s*provider Provider,\s*\) \(\*RunarContract, error\)/);
  });
});
