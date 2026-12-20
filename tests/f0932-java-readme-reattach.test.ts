/**
 * F-0932: the Java SDK README said the SDK "does not (yet) ship a fromTxId /
 * fromUtxo helper" and told readers to re-attach with
 * `new RunarContract(artifact, ctorArgs)` + `setCurrentUtxo(...)`. Both
 * helpers exist and re-extract the on-chain state and constructor args; the
 * documented pattern keeps constructor-initial state for a stateful contract
 * whose on-chain state has advanced, so the next call builds a continuation the
 * covenant rejects.
 *
 * Proves: RunarContract.java really has the factories and overloads; the README
 * no longer carries the false "does not ship" sentence or the setCurrentUtxo
 * re-attach recipe (section 8 and the FAQ), says setCurrentUtxo does not
 * refresh state, and its RunarContract API block lists fromUtxo, fromTxId,
 * callWithOptions, deploy(..., DeployOptions), deployWithWallet and
 * prepareCallWithOptions.
 * Does not prove: that every other README claim is current.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');
const README = read('packages/runar-java/README.md');
const SRC = read('packages/runar-java/src/main/java/runar/lang/sdk/RunarContract.java');

describe('F-0932: Java README re-attach documentation', () => {
  it('premise: RunarContract has the factories and overloads', () => {
    for (const sig of [
      'public static RunarContract fromUtxo(',
      'public static RunarContract fromTxId(',
      'public CallOutcome callWithOptions(',
      'public DeployOutcome deploy(Provider provider, Signer signer, DeployOptions options)',
      'public DeployWithWalletResult deployWithWallet(',
      'public PreparedCall prepareCallWithOptions(',
    ]) expect(SRC, sig).toContain(sig);
  });

  it('does not say the SDK ships no fromTxId / fromUtxo helper', () => {
    expect(README).not.toMatch(/does not \(yet\) ship/);
    expect(README).not.toMatch(/`fromTxId` \/ `fromUtxo` helper/);
  });

  it('does not recommend new RunarContract + setCurrentUtxo as the re-attach recipe', () => {
    expect(README).not.toMatch(/contract\.setCurrentUtxo\(provider\.getUtxo\(txid, vout\)\);/);
    expect(README).not.toMatch(/`setCurrentUtxo\(provider\.getUtxo\(txid, vout\)\)` if reattaching/);
  });

  it('documents fromUtxo / fromTxId and warns that setCurrentUtxo does not refresh state', () => {
    expect(README).toMatch(/RunarContract\.fromTxId\(/);
    expect(README).toMatch(/RunarContract\.fromUtxo\(/);
    expect(README).toMatch(/setCurrentUtxo`? does not (?:re-?read|refresh)/i);
  });

  it('API reference for RunarContract lists the current entry points', () => {
    const i = README.indexOf('### `runar.lang.sdk.RunarContract`');
    expect(i).toBeGreaterThan(-1);
    const block = README.slice(i, README.indexOf('### `runar.lang.sdk.Signer`'));
    for (const name of [
      'fromUtxo(', 'fromTxId(', 'callWithOptions(', 'DeployOptions', 'deployWithWallet(', 'prepareCallWithOptions(',
    ]) expect(block, name).toContain(name);
  });
});
