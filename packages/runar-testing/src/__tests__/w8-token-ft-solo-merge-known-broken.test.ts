/**
 * W8 / SoloMerge — `token-ft`'s `merge` authenticates a companion via its
 * parent transaction. This file used to pin the hole as KNOWN-BROKEN
 * (one-token-input Spend accepted and minted `otherBalance` from nothing).
 * The protocol half inverted those expectations: do not delete this file.
 *
 * `merge(sig, otherBalance, allPrevouts, otherParentTx, outputSatoshis)`:
 *
 *   - `hash256(allPrevouts) === extractHashPrevouts(preimage)` still only
 *     proves `allPrevouts` is the real prevout list. Input count is not
 *     identity.
 *   - I am the first or second 36-byte outpoint; the other of those two is
 *     the companion; companion vout must be 0 or 1; `hash256(otherParentTx)`
 *     binds that parent.
 *   - The parent walk requires the companion output's script varint to be 0xfd+LE16
 *     (token scripts are >252 B), so a P2PKH fee input cannot fill the
 *     companion slot even when `len(allPrevouts) === 72`.
 *   - Prefix `len-49` of that script must equal this input's scriptCode
 *     (after CompactSize / OP_CODESEPARATOR), and the state-tail balances
 *     must sum to `otherBalance`.
 *
 * ORACLE. `@bsv/sdk` `Spend.validate()`, via the real-crypto oracle's
 * `validateContractInput`. Never assert this family on `TestContract`.
 */

import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { Transaction, LockingScript, UnlockingScript } from '@bsv/sdk';
import {
  RunarContract,
  MockProvider,
  LocalSigner,
  extractStateFromScript,
  buildP2PKHScript,
  encodePushData,
} from 'runar-sdk';
import type { UTXO } from 'runar-sdk';
import { compile } from 'runar-compiler';
import { testKey, validateContractInput } from '../oracle/index.js';
import { TestContract } from '../test-contract.js';
import { signTestMessage } from '../crypto/ecdsa.js';

/** Why the script leg of `TestContract` cannot run these calls, and where the script does run. */
const MOCK_SCRIPT_CODE =
  'these rows mock a scriptCode that is not the compiled contract; the merge script is spent in tests/f0229-token-merge-post-genesis.test.ts';

const REPO_ROOT = join(__dirname, '..', '..', '..', '..');
const TOKEN_FT_TS = join(
  REPO_ROOT,
  'examples/ts/token-ft/FungibleTokenExample.runar.ts',
);

/** Balance the honest UTXO actually holds. */
const REAL_BALANCE = 10n;
/** Balance the attacker claims the (non-existent) other input holds. */
const PHANTOM_BALANCE = 999_999n;

/**
 * F-0881: the rejection must be the script's own verdict, not any exception.
 * `finalizeCall` runs a local pre-broadcast dry-run of the primary contract
 * input on @bsv/sdk Spend and throws this prefix when the SCRIPT refuses. An
 * SDK pre-check, an encoding error, a provider failure or a harness bug would
 * all throw something else, and a bare `accepted === false` / `.rejects.toThrow()`
 * counted every one of them as a rejection of the attack.
 */
const SCRIPT_REJECTED = /local pre-broadcast dry-run rejected the primary contract input/;

/**
 * MockProvider never drops spent coins from `getUtxos`. After deploy the
 * synthetic funding UTXO is still selectable, so coin-selection cannot be
 * trusted to pick a specific P2PKH parent. Replace the wallet contents.
 */
function replaceAddressUtxos(provider: MockProvider, address: string, next: UTXO[]): void {
  const bag = provider as unknown as { utxos: Map<string, UTXO[]> };
  bag.utxos.set(address, []);
  for (const u of next) provider.addUtxo(address, u);
}

/** Broadcast a 1-in/1-out tx whose output 0 is P2PKH (a companion vout that merge accepts). */
async function broadcastVout0P2pkh(
  provider: MockProvider,
  signer: LocalSigner,
  seed: UTXO,
  destScript: string,
  destSats: number,
): Promise<{ parentHex: string; utxo: UTXO }> {
  const tx = new Transaction();
  tx.addInput({
    sourceTXID: seed.txid,
    sourceOutputIndex: seed.outputIndex,
    unlockingScript: new UnlockingScript(),
    sequence: 0xffffffff,
  });
  tx.addOutput({
    satoshis: destSats,
    lockingScript: LockingScript.fromHex(destScript),
  });
  const sig = await signer.sign(tx.toHex(), 0, seed.script, seed.satoshis);
  const pub = await signer.getPublicKey();
  tx.inputs[0]!.unlockingScript = UnlockingScript.fromHex(
    encodePushData(sig) + encodePushData(pub),
  );
  const txid = await provider.broadcast(tx);
  return {
    parentHex: tx.toHex(),
    utxo: { txid, outputIndex: 0, satoshis: destSats, script: destScript },
  };
}

interface SoloMergeResult {
  accepted: boolean;
  error?: string;
  successorBalance?: bigint;
  successorMergeBalance?: bigint;
  /** Total inputs on the built call transaction (contract + any SDK funding). */
  inputCount?: number;
  /** How many of those inputs spend the deployed token UTXO. */
  tokenInputCount?: number;
}

/**
 * Deploy one token UTXO holding `REAL_BALANCE`, then spend it ALONE through
 * `merge`, claiming a phantom partner worth `PHANTOM_BALANCE`.
 *
 * `allPrevouts` is not guessed: it is read back off the built transaction, so
 * the `hash256(allPrevouts) === hashPrevouts` guard is genuinely satisfied
 * rather than side-stepped.
 */
async function runSoloMerge(
  /**
   * What the successor UTXO is told to carry in `mergeBalance`. Equal to the
   * `otherBalance` argument on the exploit path. The harness control sets it to
   * a DIFFERENT value to show the refusal is still the script's own verdict.
   * It does NOT exercise the covenant's hashOutputs binding: a one-input spend
   * is refused by the companion walk before hashOutputs is evaluated.
   */
  successorMergeBalance: bigint = PHANTOM_BALANCE,
): Promise<SoloMergeResult> {
  const source = readFileSync(TOKEN_FT_TS, 'utf8');
  const compiled = compile(source, { fileName: 'FungibleTokenExample.runar.ts' });
  if (!compiled.artifact) {
    throw new Error(
      'compile failed: ' +
        compiled.diagnostics.filter(d => d.severity === 'error').map(d => d.message).join('; '),
    );
  }

  const alice = testKey('alice');
  const signer = new LocalSigner(alice.privKey);
  const provider = new MockProvider();
  const address = await signer.getAddress();
  provider.addUtxo(address, {
    txid: alice.privKey.slice(0, 64),
    outputIndex: 0,
    satoshis: 500_000,
    script: buildP2PKHScript(alice.pubKey),
  });

  // `outputs` is stated explicitly because off-chain ANF uses dummy
  // extractors (the real prevouts/scriptCode do not exist yet during
  // `prepareCall`). The on-chain script recomputes the continuation itself;
  // a wrong successor here makes Spend REJECT rather than wave it through.
  const contract = new RunarContract(compiled.artifact, [
    alice.pubKey,
    REAL_BALANCE,
    0n,
    '01',
  ]);
  await contract.deploy(provider, signer, {});
  const deployTx = Transaction.fromHex(provider.getBroadcastedTxs()[0]!);
  // Snapshot BEFORE call — `call` overwrites `currentUtxo` with the successor.
  // Do not compare `sourceTXID` to `deployTx.id('hex')`: @bsv/sdk's parsed
  // input txid and `id('hex')` are not the same encoding, which is what made
  // an earlier helper look like the exploit had vanished.
  const spent = contract.getUtxo();
  if (!spent) {
    throw new Error('deploy did not leave a tracked UTXO');
  }

  try {
    await contract.call(
      'merge',
      // `allPrevouts: null` asks the SDK to fill the real prevout list in from
      // the transaction it is building — the same call shape the two-input
      // integration test uses, so the `hash256(allPrevouts) === hashPrevouts`
      // guard is genuinely satisfied rather than side-stepped. The only
      // difference here is that there is no second token input.
      [null, PHANTOM_BALANCE, null, deployTx.toHex(), 1n],
      provider,
      signer,
      {
        dryRun: true,
        outputs: [
          {
            satoshis: 1,
            state: {
              owner: alice.pubKey,
              balance: REAL_BALANCE,
              mergeBalance: successorMergeBalance,
            },
          },
        ],
      },
    );
  } catch (e) {
    return { accepted: false, error: e instanceof Error ? e.message : String(e) };
  }

  const callTx = Transaction.fromHex(provider.getBroadcastedTxs()[1]!);
  // The SDK puts the contract UTXO at input 0. Extra inputs are P2PKH fee
  // inputs and do not run this covenant.
  const accepted = validateContractInput(callTx, 0, deployTx, spent.outputIndex);
  const state = extractStateFromScript(
    compiled.artifact,
    callTx.outputs[0]!.lockingScript.toHex(),
  ) as Record<string, unknown>;

  const tokenInputCount =
    callTx.inputs[0]?.sourceOutputIndex === spent.outputIndex ? 1 : 0;

  return {
    accepted,
    successorBalance: state['balance'] as bigint,
    successorMergeBalance: state['mergeBalance'] as bigint,
    inputCount: callTx.inputs.length,
    tokenInputCount,
  };
}

describe('W8 / SoloMerge: token-ft merge authenticates a companion parent', () => {
  it('a ONE-token-input transaction is rejected (supply is not inflated)', async () => {
    const res = await runSoloMerge();

    // Exactly one TOKEN input. The SDK may append a P2PKH fee input after it;
    // that is the token+P2PKH filling of two prevouts, and must also reject.
    expect(res.accepted, res.error).toBe(false);
    // F-0881: and it was the script that refused, not an unrelated throw.
    expect(res.error, 'a one-token-input merge must be refused by the covenant script').toMatch(SCRIPT_REJECTED);
    // If the SDK built a call tx (dry-run off the script failure), it still
    // has exactly one TOKEN input. A throw before broadcast is also a reject.
    if (res.tokenInputCount !== undefined) {
      expect(res.tokenInputCount, res.error).toBe(1);
      expect(res.inputCount, res.error).toBeGreaterThanOrEqual(1);
    }
  });

  it('a token + P2PKH fee input bound as the companion parent is rejected', async () => {
    // The attack YOINK named: two prevouts (token + P2PKH), `otherParentTx`
    // is the P2PKH's REAL parent so hash256 binds, then the walk must refuse
    // a 25-byte script (varint is not 0xfd+LE16). Binding the token parent
    // instead fails earlier at `hash256(otherParentTx) === companionTxid`
    // and never reaches that walk.
    const source = readFileSync(TOKEN_FT_TS, 'utf8');
    const compiled = compile(source, { fileName: 'FungibleTokenExample.runar.ts' });
    if (!compiled.artifact) {
      throw new Error(
        'compile failed: ' +
          compiled.diagnostics.filter(d => d.severity === 'error').map(d => d.message).join('; '),
      );
    }

    const alice = testKey('alice');
    const signer = new LocalSigner(alice.privKey);
    const provider = new MockProvider();
    const address = await signer.getAddress();
    const pkhScript = buildP2PKHScript(alice.pubKey);

    const parentSeed: UTXO = {
      txid: '11'.repeat(32),
      outputIndex: 0,
      satoshis: 100_000,
      script: pkhScript,
    };
    provider.addUtxo(address, parentSeed);
    const parent = await broadcastVout0P2pkh(provider, signer, parentSeed, pkhScript, 50_000);

    provider.addUtxo(address, {
      txid: '22'.repeat(32),
      outputIndex: 0,
      satoshis: 500_000,
      script: pkhScript,
    });

    const contract = new RunarContract(compiled.artifact, [
      alice.pubKey,
      REAL_BALANCE,
      0n,
      '01',
    ]);
    await contract.deploy(provider, signer, {});
    const deployTx = Transaction.fromHex(provider.getBroadcastedTxs()[1]!);
    const spent = contract.getUtxo();
    if (!spent) throw new Error('deploy did not leave a tracked UTXO');

    replaceAddressUtxos(provider, address, [parent.utxo]);
    contract.connect(provider, signer);

    // R67: `extractScriptCode` now supplies the contract's REAL codePart
    // (previously an empty dummy), so `merge`'s off-chain walk of
    // `otherParentTx` runs on realistic data too — and a 25-byte P2PKH
    // script where the walk expects a `0xfd`-prefixed token script can
    // compute a garbage `scriptLen` that genuinely runs past the buffer.
    // `substr` is abort-faithful (N-171/R67), so that surfaces as
    // `prepareCall` throwing instead of silently clamping to a wrong
    // value and deferring the rejection to `finalizeCall`'s on-chain
    // dry-run. Either way the call is rejected; a throw here is just an
    // earlier, equally valid rejection point.
    let prepared;
    let prepareError: unknown;
    try {
      prepared = await contract.prepareCall(
        'merge',
        [null, PHANTOM_BALANCE, null, parent.parentHex, 1n],
        {
          dryRun: true,
          outputs: [
            {
              satoshis: 1,
              state: {
                owner: alice.pubKey,
                balance: REAL_BALANCE,
                mergeBalance: PHANTOM_BALANCE,
              },
            },
          ],
        },
      );
    } catch (e) {
      prepareError = e;
    }
    if (prepareError !== undefined || !prepared) {
      // Rejected before a signature was ever built — still a rejection.
      expect(prepareError, 'prepareCall must throw, not silently return').toBeInstanceOf(Error);
      // F-0881: any Error used to pass here. The refusal must be the companion
      // walk running off the end of the P2PKH parent (the interpreter's
      // abort-faithful `substr`), not an SDK pre-check or an encoding fault.
      expect((prepareError as Error).message).toMatch(
        /ANF interpreter could not evaluate the method body[\s\S]*substr: start \d+, length \d+ is outside/,
      );
      return;
    }

    let mIdx = 0;
    if (prepared._parentStateful) {
      const pubMethods = compiled.artifact.abi.methods.filter(m => m.isPublic);
      if (pubMethods.length > 1) {
        const idx = pubMethods.findIndex(m => m.name === 'merge');
        if (idx >= 0) mIdx = idx;
      }
    }
    const sigSubscript = prepared._parentStateful
      ? contract.getSubscriptForSigning(prepared._contractUtxo.script, mIdx)
      : prepared._contractUtxo.script;
    const signatures: Record<number, string> = {};
    const txHex = prepared.tx.toHex();
    for (const idx of prepared.sigIndices) {
      signatures[idx] = await signer.sign(
        txHex, 0, sigSubscript, prepared._contractUtxo.satoshis,
      );
    }
    await expect(contract.finalizeCall(prepared, signatures)).rejects.toThrow(SCRIPT_REJECTED);

    const callTx = prepared.tx;
    expect(callTx.inputs.length, 'token + P2PKH').toBe(2);
    expect(callTx.inputs[1]!.sourceOutputIndex).toBe(0);
    expect(callTx.inputs[1]!.sourceTXID).toBe(parent.utxo.txid);

    let accepted = false;
    try {
      accepted = validateContractInput(callTx, 0, deployTx, spent.outputIndex);
    } catch {
      accepted = false;
    }
    expect(accepted).toBe(false);
  });

  it('harness control: a different successor mergeBalance is refused at the same script point as the exploit', async () => {
    // Same single-input spend, same `otherBalance` argument, but the successor
    // UTXO is built with a mergeBalance one off. The spend is refused at the
    // same point as the exploit above (the companion walk), so this only shows
    // that the harness surfaces the Spend verdict. It does NOT show that the
    // hashOutputs binding is live: that needs a passing two-input merge whose
    // successor is off by one (tracked as a follow-up).
    const res = await runSoloMerge(PHANTOM_BALANCE + 1n);

    expect(res.accepted).toBe(false);
    // F-0881: a script verdict, not an SDK/harness throw.
    expect(res.error, 'the control must be refused by the covenant script').toMatch(SCRIPT_REJECTED);
  });

  it('two honest token inputs with agreeing balances still spend', async () => {
    const source = readFileSync(TOKEN_FT_TS, 'utf8');
    const compiled = compile(source, { fileName: 'FungibleTokenExample.runar.ts' });
    if (!compiled.artifact) {
      throw new Error(
        'compile failed: ' +
          compiled.diagnostics.filter(d => d.severity === 'error').map(d => d.message).join('; '),
      );
    }

    const alice = testKey('alice');
    const signer = new LocalSigner(alice.privKey);
    const provider = new MockProvider();
    const address = await signer.getAddress();
    provider.addUtxo(address, {
      txid: alice.privKey.slice(0, 64),
      outputIndex: 0,
      satoshis: 500_000,
      script: buildP2PKHScript(alice.pubKey),
    });

    const tokenId = '01';
    const balA = 400n;
    const balB = 600n;
    const contractA = new RunarContract(compiled.artifact, [alice.pubKey, balA, 0n, tokenId]);
    await contractA.deploy(provider, signer, {});
    const parentA = provider.getBroadcastedTxs()[0]!;
    const utxoA = contractA.getUtxo();
    if (!utxoA) throw new Error('deploy A did not leave a tracked UTXO');
    const deployTxA = Transaction.fromHex(parentA);

    const contractB = new RunarContract(compiled.artifact, [alice.pubKey, balB, 0n, tokenId]);
    await contractB.deploy(provider, signer, {});
    const parentB = provider.getBroadcastedTxs()[1]!;
    const utxoB = contractB.getUtxo();
    if (!utxoB) throw new Error('deploy B did not leave a tracked UTXO');

    try {
      await contractA.call(
        'merge',
        [null, balB, null, parentB, 1n],
        provider,
        signer,
        {
          dryRun: true,
          additionalContractInputs: [utxoB],
          additionalContractInputArgs: [[null, balA, null, parentA, 1n]],
          outputs: [
            {
              satoshis: 1,
              state: {
                owner: alice.pubKey,
                balance: balA,
                mergeBalance: balB,
              },
            },
          ],
        },
      );
    } catch (e) {
      expect.fail(e instanceof Error ? e.message : String(e));
    }

    const callTx = Transaction.fromHex(provider.getBroadcastedTxs()[2]!);
    const accepted = validateContractInput(callTx, 0, deployTxA, utxoA.outputIndex);
    const acceptedB = validateContractInput(callTx, 1, Transaction.fromHex(parentB), utxoB.outputIndex);
    const state = extractStateFromScript(
      compiled.artifact,
      callTx.outputs[0]!.lockingScript.toHex(),
    ) as Record<string, unknown>;

    expect(accepted, 'input 0 Spend').toBe(true);
    expect(acceptedB, 'input 1 Spend').toBe(true);
    expect((state['balance'] as bigint) + (state['mergeBalance'] as bigint)).toBe(balA + balB);
  });
});

// ---------------------------------------------------------------------------
// Documentation: the security claim must not come back
// ---------------------------------------------------------------------------

/** Every surface `conformance/tests/token-ft/source.json` points at. */
const TOKEN_FT_SOURCES = [
  'examples/ts/token-ft/FungibleTokenExample.runar.ts',
  'examples/sol/token-ft/FungibleTokenExample.runar.sol',
  'examples/move/token-ft/FungibleTokenExample.runar.move',
  'examples/go/token-ft/FungibleTokenExample.runar.go',
  'examples/rust/token-ft/FungibleTokenExample.runar.rs',
  'examples/python/token-ft/FungibleTokenExample.runar.py',
  'examples/zig/token-ft/FungibleTokenExample.runar.zig',
  'examples/ruby/token-ft/FungibleTokenExample.runar.rb',
  'examples/java/src/main/java/runar/examples/token-ft/FungibleTokenExample.runar.java',
];

/** Extra in-repo sentences that repeated the same false claim. */
const EXTRA_CLAIM_FILES = [
  'integration/ts/fungible-token.test.ts',
  'integration/go/token_ft_test.go',
  'integration/rust/tests/fungible_token.rs',
  'docs/formats/solidity.md',
];

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const result = new Uint8Array(parts.reduce((n, part) => n + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}

function littleEndian(value: bigint, width: number): Uint8Array {
  const result = new Uint8Array(width);
  let remaining = value;
  for (let i = 0; i < width; i++) {
    result[i] = Number(remaining & 0xffn);
    remaining >>= 8n;
  }
  return result;
}

function compactSize(value: bigint): Uint8Array {
  if (value < 0xfdn) return littleEndian(value, 1);
  if (value <= 0xffffn) return concatBytes(new Uint8Array([0xfd]), littleEndian(value, 2));
  if (value <= 0xffffffffn) return concatBytes(new Uint8Array([0xfe]), littleEndian(value, 4));
  return concatBytes(new Uint8Array([0xff]), littleEndian(value, 8));
}

function hash256Bytes(data: Uint8Array): Uint8Array {
  const first = createHash('sha256').update(data).digest();
  return new Uint8Array(createHash('sha256').update(first).digest());
}

function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('hex');
}

/**
 * A syntactically sufficient companion parent for the source interpreter.
 * Only output zero is walked; the caller chooses the exact CompactSize bytes
 * so canonical and non-canonical encodings can share the rest of the fixture.
 */
function companionFixture(outputCount: Uint8Array): {
  parent: Uint8Array;
  scriptCode: Uint8Array;
} {
  const alice = testKey('alice');
  const owner = new Uint8Array(Buffer.from(alice.pubKey, 'hex'));
  // Full locking script is 255 bytes.  The executed OP_CODESEPARATOR removes
  // the 0x61ab prologue, leaving a 253-byte scriptCode with a 0xfd prefix.
  const body = concatBytes(
    new Uint8Array(204).fill(0x51),
    owner,
    littleEndian(7n, 8),
    littleEndian(5n, 8),
  );
  const lockingScript = concatBytes(new Uint8Array([0x61, 0xab]), body);
  // Make the principal 0xfd boundary fixture a genuinely complete 253-output
  // transaction.  The wider-count cases below intentionally exercise only
  // offset decoding: materialising 65,536 or 4,294,967,296 outputs would make
  // a focused parser test impractical.
  const remainingOutputs = outputCount.length === 3 &&
    outputCount[0] === 0xfd && outputCount[1] === 0xfd && outputCount[2] === 0
    ? new Uint8Array(9 * 252)
    : new Uint8Array(0);
  const parent = concatBytes(
    littleEndian(2n, 4),
    new Uint8Array([1]),
    new Uint8Array(36),
    new Uint8Array([0]),
    new Uint8Array([0xff, 0xff, 0xff, 0xff]),
    outputCount,
    littleEndian(1n, 8),
    compactSize(BigInt(lockingScript.length)),
    lockingScript,
    remainingOutputs,
    littleEndian(0n, 4),
  );
  return { parent, scriptCode: concatBytes(compactSize(BigInt(body.length)), body) };
}

function runCompanionCountCase(sourcePath: string, outputCount: Uint8Array) {
  const source = readFileSync(join(REPO_ROOT, sourcePath), 'utf8');
  const alice = testKey('alice');
  const token = TestContract.fromSource(source, {
    owner: alice.pubKey,
    balance: 30n,
    mergeBalance: 0n,
    tokenId: '01',
  }, sourcePath);
  const { parent, scriptCode } = companionFixture(outputCount);
  const myOutpoint = new Uint8Array(36).fill(0x11);
  const companionOutpoint = concatBytes(hash256Bytes(parent), new Uint8Array(4));
  // Put the companion first and this input second.  This also avoids relying
  // on the reference interpreter's branch-local reassignment handling for
  // Python, while exercising the contract's explicit second-input path.
  const allPrevouts = concatBytes(companionOutpoint, myOutpoint);
  token.setMockPreimageBytes({
    hashPrevouts: hash256Bytes(allPrevouts),
    outpoint: myOutpoint,
    scriptCode,
  });
  return token.call('merge', {
    ...(sourcePath.endsWith('.runar.zig') ? { ctx: 0n } : {}),
    sig: signTestMessage(alice.privKey),
    otherBalance: 12n,
    allPrevouts: hex(allPrevouts),
    otherParentTx: hex(parent),
    outputSatoshis: 1n,
  }, { interpreterOnly: MOCK_SCRIPT_CODE });
}

describe('W8 / SoloMerge: companion output-count CompactSize', () => {
  // Python branch-local assignments and Zig tuple literals are known limits
  // of TestContract's AST interpreter.  Their positive cases run in the
  // native example suites; every surface still gets the negative parse pin.
  const interpreterPositiveSources = TOKEN_FT_SOURCES.filter(
    sourcePath => !sourcePath.endsWith('.runar.py') && !sourcePath.endsWith('.runar.zig'),
  );
  for (const sourcePath of interpreterPositiveSources) {
    it(`${sourcePath} accepts the 0xfd boundary and locates output zero`, () => {
      const result = runCompanionCountCase(sourcePath, compactSize(253n));
      expect(result.success, result.error).toBe(true);
    });
  }

  for (const sourcePath of TOKEN_FT_SOURCES) {
    it(`${sourcePath} rejects a non-canonical 0xfd output count`, () => {
      expect(runCompanionCountCase(sourcePath, new Uint8Array([0xfd, 0xfc, 0x00])).success).toBe(false);
    });
  }

  it.each([
    ['one-byte', compactSize(1n)],
    ['0xfe', compactSize(65_536n)],
    ['0xff', compactSize(4_294_967_296n)],
  ])('the TypeScript surface accepts a canonical %s output count', (_label, encoded) => {
    const result = runCompanionCountCase(TOKEN_FT_SOURCES[0]!, encoded);
    expect(result.success, result.error).toBe(true);
  });

  it.each([
    ['zero', new Uint8Array([0x00])],
    ['truncated 0xfd', new Uint8Array([0xfd])],
    ['non-canonical 0xfe', new Uint8Array([0xfe, 0xff, 0xff, 0x00, 0x00])],
    ['non-canonical 0xff', new Uint8Array([0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00])],
  ])('the TypeScript surface rejects %s', (_label, encoded) => {
    expect(runCompanionCountCase(TOKEN_FT_SOURCES[0]!, encoded).success).toBe(false);
  });
});

/**
 * Phrases that assert the merge is safe. Each was present before W8. Matching
 * is case-insensitive so a re-capitalisation cannot smuggle one back.
 */
const FORBIDDEN_CLAIMS: Array<{ pattern: RegExp; why: string }> = [
  { pattern: /secure merge/i, why: 'calls the merge secure' },
  { pattern: /anti-inflation/i, why: 'claims an anti-inflation property' },
  { pattern: /why this is secure/i, why: 'presents a security proof' },
  { pattern: /prevents the inflation attack/i, why: 'claims inflation is prevented' },
  { pattern: /preventing inflation/i, why: 'claims inflation is prevented' },
];

describe('W8 / SoloMerge: no token-ft source claims the merge is secure', () => {
  for (const rel of TOKEN_FT_SOURCES) {
    it(`${rel} carries no security claim for merge`, () => {
      const text = readFileSync(join(REPO_ROOT, rel), 'utf8');
      const hits = FORBIDDEN_CLAIMS.filter(c => c.pattern.test(text)).map(c => c.why);
      expect(hits, `${rel}: ${hits.join('; ')}`).toEqual([]);
    });

    it(`${rel} describes the companion-parent merge`, () => {
      const text = readFileSync(join(REPO_ROOT, rel), 'utf8');
      expect(
        /otherParentTx|other_parent_tx|otherParentTx|companion-parent merge/i.test(text),
        `${rel}: expected otherParentTx / companion-parent wording`,
      ).toBe(true);
    });
  }

  for (const rel of EXTRA_CLAIM_FILES) {
    it(`${rel} carries no security claim for merge`, () => {
      const text = readFileSync(join(REPO_ROOT, rel), 'utf8');
      const hits = FORBIDDEN_CLAIMS.filter(c => c.pattern.test(text)).map(c => c.why);
      expect(hits, `${rel}: ${hits.join('; ')}`).toEqual([]);
    });
  }
});
