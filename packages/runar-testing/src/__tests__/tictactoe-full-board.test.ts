/**
 * AG-BUG-055 / CL-BUG-265 (user decision 2026-12-28): TicTacToe.move must not fill the board.
 *
 * `move` leads to another round. A ninth `move` used to leave a full board: no cell is empty, so
 * `move`, `moveAndWin` and `moveAndTie` all refuse, and only `cancel`, signed by both players,
 * could free the pot. `move` now asserts countOccupied() < 8, so the ninth mark must go through
 * `moveAndWin` or `moveAndTie`, which pay out.
 *
 * Every spend is built by the TS SDK and judged by `@bsv/sdk` Spend on its real BIP-143 preimage.
 *
 * Proves, for v1 and v2: eight moves in turn are accepted; the ninth `move` is refused; on the
 * same board `moveAndTie` is accepted when X has no line, and `moveAndWin` when X has one, so the
 * ninth mark always has a method that pays out, also when a line was completed with plain `move`.
 * Does not prove: anything about a player who stops playing. The contract has no timeout.
 * That every source format in every tier gives these bytes is checked by n027-example-deposits.
 */

import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { basename, join } from 'node:path';
import { compile } from 'runar-compiler';
import { RunarContract, MockProvider, LocalSigner, buildP2PKHScript } from 'runar-sdk';
import { Transaction } from '@bsv/sdk';
import type { RunarArtifact } from 'runar-ir-schema';
import { testKey, validateContractInput } from '../oracle/real-crypto-execution.js';

const DIR = join(__dirname, '..', '..', '..', '..', 'examples', 'ts', 'tic-tac-toe');
const BET = 5_000;
const X = testKey('alice');
const O = testKey('bob');

class Recording extends MockProvider {
  last: Transaction | undefined;
  override async broadcast(tx: Transaction): Promise<string> {
    this.last = tx;
    return super.broadcast(tx);
  }
}

function artifactOf(file: string): RunarArtifact {
  const path = join(DIR, file);
  const r = compile(readFileSync(path, 'utf8'), { fileName: basename(path) });
  if (!r.artifact) throw new Error(r.diagnostics.map((d) => d.message).join(' | '));
  return r.artifact as unknown as RunarArtifact;
}

/** Deploy, join and play `cells` in turn with `move`; every step must pass Spend. */
async function play(file: string, cells: number[]) {
  const provider = new Recording();
  for (const k of [X, O]) {
    provider.addUtxo(await new LocalSigner(k.privKey).getAddress(), {
      txid: k.privKey.slice(0, 64), outputIndex: 0, satoshis: 5_000_000, script: buildP2PKHScript(k.pubKey),
    });
  }
  const game = new RunarContract(artifactOf(file), [X.pubKey, BigInt(BET)]);
  await game.deploy(provider, new LocalSigner(X.privKey), { satoshis: BET });
  let prev = Transaction.fromHex(provider.getBroadcastedTxs()[0]!);

  const step = async (
    method: string,
    args: unknown[],
    who: typeof X,
    options: Record<string, unknown> = {},
  ): Promise<{ ok: boolean; error: string }> => {
    provider.last = undefined;
    let error = '';
    try {
      await game.call(method, args, provider, new LocalSigner(who.privKey), options);
    } catch (e) {
      error = String(e);
    }
    if (!provider.last) throw new Error(`${method}: no transaction was built: ${error}`);
    const tx = Transaction.fromHex((provider.last as Transaction).toHex());
    try {
      const ok = validateContractInput(tx, 0, prev, 0);
      if (ok) prev = tx;
      return { ok, error };
    } catch (e) {
      return { ok: false, error: String(e) };
    }
  };

  const joined = await step('join', [O.pubKey, null], O, { satoshis: 2 * BET });
  expect(joined.ok, joined.error).toBe(true);
  for (const [i, cell] of cells.entries()) {
    const who = i % 2 === 0 ? X : O;
    const r = await step('move', [BigInt(cell), who.pubKey, null], who);
    expect(r.ok, `move ${i + 1} on cell ${cell}: ${r.error}`).toBe(true);
  }
  return step;
}

const payTo = (k: typeof X, satoshis: number) => ({ scriptHex: buildP2PKHScript(k.pubKey), satoshis });

// Cell 8 stays empty. X O X / X X O / O _ _ style boards:
//   tie board:  X 0 2 3 7, O 1 4 5 6; X on 8 completes no line.
//   line board: X 0 1 2 5, O 3 4 6 7; X completed the top row with plain move.
const TIE = [0, 1, 2, 4, 3, 5, 7, 6];
const LINE = [0, 3, 1, 4, 2, 6, 5, 7];

for (const file of ['TicTacToe.runar.ts', 'TicTacToe.v2.runar.ts']) {
  describe(`${file}: move cannot fill the board (@bsv/sdk Spend)`, () => {
    it('refuses the ninth move and accepts moveAndTie on the same board', async () => {
      const step = await play(file, TIE);
      expect((await step('move', [8n, X.pubKey, null], X)).ok, 'the ninth move was ACCEPTED').toBe(false);
      const tie = await step('moveAndTie', [8n, X.pubKey, null, '00'.repeat(20), 0n], X, {
        terminalOutputs: [payTo(X, BET), payTo(O, BET)],
      });
      expect(tie.ok, tie.error).toBe(true);
    }, 120_000);

    it('refuses the ninth move and accepts moveAndWin when X already has a line', async () => {
      const step = await play(file, LINE);
      expect((await step('move', [8n, X.pubKey, null], X)).ok, 'the ninth move was ACCEPTED').toBe(false);
      const win = await step('moveAndWin', [8n, X.pubKey, null, '00'.repeat(20), 0n], X, {
        terminalOutputs: [payTo(X, 2 * BET)],
      });
      expect(win.ok, win.error).toBe(true);
    }, 120_000);
  });
}
