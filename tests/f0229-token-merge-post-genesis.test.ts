/**
 * F-0229 (AG-BUG-054): FungibleToken.merge refused every token UTXO made by an
 * earlier token spend.
 *
 * merge authenticates the other input by walking that input's parent
 * transaction. The walk accepted parent unlocking scripts shorter than 253
 * bytes only, and output 0 only. A token spend carries its preimage in the
 * unlocking script (thousands of bytes), and `transfer` puts the change in
 * output 1. So two tokens could be merged only straight after their deploy.
 *
 * Proves, on the compiled TypeScript example and the @bsv/sdk Spend engine with
 * real signatures and strict rules:
 *   - tokens from `send`, `transfer` (both outputs) and `merge` can be merged,
 *     and both token inputs accept the transaction;
 *   - the wider walk does not let a spender invent balance. Each attack spends
 *     a real companion input, and where a check is there to stop it, the same
 *     attack is accepted by a copy of the contract without that check.
 *
 * Does not prove: that a token descends from an honest issue. Anyone can deploy
 * this script with any tokenId and any balance; merge checks the code and the
 * state of the companion, not its history. The other eight formats are held to
 * the same bytes by the conformance suite.
 */
import { describe, it, expect } from 'vitest';
import { LocalSigner, RunarContract } from 'runar-sdk';
import type { RunarArtifact } from 'runar-ir-schema';
import { testKey } from '../packages/runar-testing/src/index.js';
import {
  type Coin, coin, compactSize, compileSource, fundingTx, le, lockingScript, outpoint, readSource, spend, utxoOf,
} from './helpers/covenant-chain.js';

const FILE = 'examples/ts/token-ft/FungibleTokenExample.runar.ts';
const SOURCE = readSource(FILE);
const TOKEN = compileSource(SOURCE, FILE);
const ALICE = testKey('alice');
const BOB = testKey('bob');
const TOKEN_ID = 'deadbeef';
const PKH = '00'.repeat(20);
const SATS = 1000;

const tokenScript = (balance: bigint, mergeBalance = 0n, artifact = TOKEN, owner = ALICE.pubKey): string =>
  lockingScript(artifact, [owner, balance, mergeBalance, TOKEN_ID]);

const deploy = (balance: bigint, artifact = TOKEN, satoshis = SATS): Coin =>
  coin(fundingTx([tokenScript(balance, 0n, artifact)], undefined, satoshis));

function call(c: Coin, method: string, args: unknown[], artifact = TOKEN) {
  return {
    contract: RunarContract.fromUtxo(artifact, utxoOf(c)),
    method,
    args,
    signer: new LocalSigner(ALICE.privKey),
    changePKH: PKH,
  };
}

const accepted = (verdicts: { ok: boolean }[]) => verdicts.map((v) => v.ok);

/** A real token spend that must be accepted; returns its outputs as coins. */
async function honest(c: Coin, method: 'send' | 'transfer', args: unknown[], balances: bigint[]): Promise<Coin[]> {
  const r = await spend([c], [call(c, method, [null, ALICE.pubKey, ...args, BigInt(SATS)])],
    balances.map((b) => ({ satoshis: SATS, script: tokenScript(b) })));
  expect(r.verdicts).toEqual([{ ok: true }]);
  return balances.map((_, i) => r.coin(i));
}

interface Side {
  c: Coin;
  /** Balance the other input claims for this one. */
  claimed: bigint;
  /** Parent handed to the other input; the real one by default. */
  parent?: string;
  /** This input runs no covenant and needs no unlocking data. */
  free?: boolean;
}

/** Spends two coins with merge; `successor` is the (balance, mergeBalance) of the output. */
function merge(a: Side, b: Side, successor: [bigint, bigint] = [a.claimed, b.claimed], artifact = TOKEN) {
  const prevouts = outpoint(a.c) + outpoint(b.c);
  const side = (me: Side, other: Side) =>
    me.free ? null : call(me.c, 'merge', [null, other.claimed, prevouts, other.parent ?? other.c.txHex, BigInt(SATS)], artifact);
  return spend([a.c, b.c], [side(a, b), side(b, a)],
    [{ satoshis: SATS, script: tokenScript(successor[0], successor[1], artifact) }]);
}

describe('F-0229: tokens made by an earlier token spend can be merged', () => {
  it('baseline: two freshly deployed tokens', async () => {
    const r = await merge({ c: deploy(400n), claimed: 400n }, { c: deploy(600n), claimed: 600n });
    expect(r.verdicts).toEqual([{ ok: true }, { ok: true }]);
  });

  it('two tokens from `send` (long parent unlocking script, output 0)', async () => {
    const [a] = await honest(deploy(400n), 'send', [], [400n]);
    const [b] = await honest(deploy(600n), 'send', [], [600n]);
    expect(b!.tx.inputs[0]!.unlockingScript!.toHex().length / 2).toBeGreaterThanOrEqual(253);
    const r = await merge({ c: a!, claimed: 400n }, { c: b!, claimed: 600n });
    expect(r.verdicts).toEqual([{ ok: true }, { ok: true }]);
  });

  it('a `transfer` change output (output 1) with a deployed token, in either input order', async () => {
    const [, change] = await honest(deploy(1000n, TOKEN, 2 * SATS), 'transfer', [900n], [900n, 100n]);
    const fresh = deploy(50n);
    const change1 = { c: change!, claimed: 100n };
    const other = { c: fresh, claimed: 50n };
    expect((await merge(change1, other)).verdicts).toEqual([{ ok: true }, { ok: true }]);
    expect((await merge(other, change1)).verdicts).toEqual([{ ok: true }, { ok: true }]);
  });

  it('both outputs of one `transfer`, which share a parent', async () => {
    const [to, change] = await honest(deploy(1000n, TOKEN, 2 * SATS), 'transfer', [900n], [900n, 100n]);
    const r = await merge({ c: to!, claimed: 900n }, { c: change!, claimed: 100n });
    expect(r.verdicts).toEqual([{ ok: true }, { ok: true }]);
  });

  // The walk has separate code for each parent input.
  it.each([[[300]], [[300, 0]], [[0, 300]], [[300, 0, 0]], [[0, 300, 0]], [[0, 0, 300]], [[253, 300, 65_535]]])(
    'a parent with unlocking scripts of %j bytes',
    async (lengths) => {
      const parent = (balance: bigint) => coin(fundingTx([tokenScript(balance)], lengths.map((n) => 'ab'.repeat(n))));
      const r = await merge({ c: parent(400n), claimed: 400n }, { c: parent(600n), claimed: 600n });
      expect(r.verdicts).toEqual([{ ok: true }, { ok: true }]);
    },
  );

  it('a token deployed in output 1 behind a short output 0 needs a `send` first', async () => {
    const behind = coin(fundingTx([`76a914${PKH}88ac`, tokenScript(600n)]), 1);
    const [direct] = (await merge({ c: deploy(400n), claimed: 400n }, { c: behind, claimed: 600n })).verdicts;
    expect(direct!.ok).toBe(false);
    const [moved] = await honest(behind, 'send', [], [600n]);
    const r = await merge({ c: deploy(400n), claimed: 400n }, { c: moved!, claimed: 600n });
    expect(r.verdicts).toEqual([{ ok: true }, { ok: true }]);
  });

  it('a merged token again, and `send` clears the history once the parent is too long to walk', async () => {
    // Each merge carries the parent of the other input, so the unlocking
    // scripts grow with every merge. Past 65535 bytes the walk refuses.
    const longest = (c: Coin) => Math.max(...c.tx.inputs.map((i) => i.unlockingScript!.toHex().length / 2));
    let acc = deploy(1n);
    let total = 1n;
    let merges = 0;
    while (longest(acc) <= 0xffff) {
      const r = await merge({ c: acc, claimed: total }, { c: deploy(1n), claimed: 1n });
      expect(r.verdicts, `merge ${merges + 1}`).toEqual([{ ok: true }, { ok: true }]);
      acc = r.coin();
      total += 1n;
      merges += 1;
    }
    expect(merges).toBeGreaterThanOrEqual(3);
    const tooLong = await merge({ c: acc, claimed: total }, { c: deploy(1n), claimed: 1n });
    expect(accepted(tooLong.verdicts)).toEqual([true, false]);

    const [reset] = await honest(acc, 'send', [], [total]);
    const r = await merge({ c: reset!, claimed: total }, { c: deploy(1n), claimed: 1n });
    expect(r.verdicts).toEqual([{ ok: true }, { ok: true }]);
  });
});

/** `forged` serialized as an output list, for hiding inside an unlocking script. */
const outputList = (script: string) => '01' + le(1, 8) + compactSize(script.length / 2) + script;

/** The contract without some of its checks; each must be present. */
function without(...edits: [RegExp, string][]): RunarArtifact {
  let source = SOURCE;
  for (const [pattern, replacement] of edits) {
    const next = source.replace(pattern, replacement);
    expect(next, `${pattern} must match the contract source`).not.toBe(source);
    source = next;
  }
  return compileSource(source, FILE);
}

describe('F-0229: the wider walk does not let a spender invent balance', () => {
  const FORGED = 1_000_000n;
  const P2PKH = '76a914' + '11'.repeat(20) + '88ac';

  /**
   * A companion whose parent unlocking script hides a token output list where a
   * walk that skips `misread` bytes would look for the outputs. The real output
   * 0 is `real`.
   */
  function hiddenList(misread: number, length: number, artifact: RunarArtifact, real: string): Coin {
    const marker = compactSize(length).length / 2;
    const landing = 1 + misread + 4 - marker; // walk: 1 length byte, `misread` bytes, sequence
    const head = '00'.repeat(landing) + outputList(tokenScript(FORGED, 0n, artifact));
    return coin(fundingTx([real], [head + '00'.repeat(length - head.length / 2)]));
  }

  it('an output list hidden in a parent unlocking script behind a 0xfd length', async () => {
    const attack = (artifact: RunarArtifact) =>
      merge({ c: deploy(10n, artifact), claimed: 10n },
        { c: hiddenList(253, 8000, artifact, tokenScript(1n, 0n, artifact)), claimed: FORGED }, undefined, artifact);
    expect((await attack(TOKEN)).verdicts[0]!.ok).toBe(false);
    // Reading the marker byte as the length accepts it.
    const naive = without([/if \(sl === 253n\)/g, 'if (sl === 1253n)']);
    expect((await attack(naive)).verdicts[0]).toEqual({ ok: true });
  });

  it('an output list hidden in a parent unlocking script of more than 65535 bytes (0xfe length)', async () => {
    const attack = (artifact: RunarArtifact) =>
      merge({ c: deploy(10n, artifact), claimed: 10n },
        { c: hiddenList(254, 70_000, artifact, tokenScript(1n, 0n, artifact)), claimed: FORGED }, undefined, artifact);
    expect((await attack(TOKEN)).verdicts[0]!.ok).toBe(false);
    const naive = without([/assert\(sl <= 253n\);/g, '']);
    expect((await attack(naive)).verdicts[0]).toEqual({ ok: true });
  });

  it('the balance of output 0 claimed for a companion in output 1, and the reverse', async () => {
    const claim = async (vout: number, claimed: bigint, artifact = TOKEN) => {
      const c = coin(fundingTx([tokenScript(900n, 0n, artifact), tokenScript(100n, 0n, artifact)]), vout);
      return accepted((await merge({ c: deploy(10n, artifact), claimed: 10n }, { c, claimed }, undefined, artifact)).verdicts);
    };
    expect(await claim(1, 900n)).toEqual([false, false]);
    expect(await claim(0, 100n)).toEqual([false, false]);
    expect(await claim(1, 100n)).toEqual([true, true]);
    // A walk that stops at output 0 for every companion lets the lie through.
    const outputZeroOnly = without([/if \(companionVout === 1n\)/, 'if (companionVout === 7n)']);
    expect((await claim(1, 900n, outputZeroOnly))[0]).toBe(true);
  });

  it('a P2PKH output 1 beside a token in output 0', async () => {
    const c = coin(fundingTx([tokenScript(FORGED), P2PKH]), 1);
    const r = await merge({ c: deploy(10n), claimed: 10n }, { c, claimed: FORGED, free: true });
    expect(r.verdicts[0]!.ok).toBe(false);
  });

  it('a companion in output 2, which no token method creates', async () => {
    const c = coin(fundingTx([tokenScript(1n), tokenScript(2n), tokenScript(3n)]), 2);
    for (const claimed of [1n, 2n, 3n]) {
      const r = await merge({ c: deploy(10n), claimed: 10n }, { c, claimed });
      expect(r.verdicts[0]!.ok).toBe(false);
    }
  });

  it('a companion parent with four inputs', async () => {
    const parent = (n: number) => coin(fundingTx([tokenScript(5n)], Array.from({ length: n }, () => 'ab'.repeat(300))));
    const run = async (n: number) =>
      (await merge({ c: deploy(10n), claimed: 10n }, { c: parent(n), claimed: 5n })).verdicts[0]!.ok;
    expect(await run(3)).toBe(true);
    expect(await run(4)).toBe(false);
  });

  it('a parent that is not the parent of the companion', async () => {
    const r = await merge({ c: deploy(10n), claimed: 10n },
      { c: deploy(1n), claimed: FORGED, parent: deploy(FORGED).txHex });
    expect(r.verdicts[0]!.ok).toBe(false);
  });

  it('a companion that runs no covenant: token code behind another two-byte prologue', async () => {
    // OP_1 OP_RETURN in place of OP_NOP OP_CODESEPARATOR: anyone can spend it,
    // and every later byte equals the token script.
    const attack = async (artifact: RunarArtifact) => {
      const c = coin(fundingTx(['516a' + tokenScript(FORGED, 0n, artifact).slice(4)]));
      return accepted((await merge({ c: deploy(10n, artifact), claimed: 10n },
        { c, claimed: FORGED, free: true }, undefined, artifact)).verdicts);
    };
    expect(await attack(TOKEN)).toEqual([false, true]);
    expect(await attack(without([/assert\(prologue === 43873n\);/, '']))).toEqual([true, true]);
  });

  it('a successor that differs from the two balances', async () => {
    const [a] = await honest(deploy(400n), 'send', [], [400n]);
    const [b] = await honest(deploy(600n), 'send', [], [600n]);
    const sides: [Side, Side] = [{ c: a!, claimed: 400n }, { c: b!, claimed: 600n }];
    expect(accepted((await merge(...sides, [400n, 601n])).verdicts)).toEqual([false, false]);
    expect(accepted((await merge(...sides, [400n, 600n])).verdicts)).toEqual([true, true]);
  });

  it('a companion that belongs to another owner cannot be merged into mine', async () => {
    const c = coin(fundingTx([tokenScript(600n, 0n, TOKEN, BOB.pubKey)]));
    const r = await merge({ c: deploy(400n), claimed: 400n }, { c, claimed: 600n });
    expect(r.verdicts[1]!.ok).toBe(false);
  });
});
