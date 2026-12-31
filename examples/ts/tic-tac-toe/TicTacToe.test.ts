// INTERPRETER-ONLY: spendability covered by integration/ts/tic-tac-toe.test.ts
// (real deploy + join + move + terminal payout against a BSV regtest node, compiling
//  examples/ts/tic-tac-toe/TicTacToe.runar.ts — this file's contract).
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { TestContract, ALICE, BOB, signTestMessage } from 'runar-testing';

// ---------------------------------------------------------------------------
// Byte-level helpers for pre-computing terminal method output hashes.
// Used to configure setMockPreimageBytes so hash256(payout) == extractOutputHash.
// ---------------------------------------------------------------------------

function hexToU8(hex: string): Uint8Array {
  const buf = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) buf[i / 2] = parseInt(hex.slice(i, i + 2), 16);
  return buf;
}
function catU8(...arrays: Uint8Array[]): Uint8Array {
  const total = arrays.reduce((s, a) => s + a.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrays) { out.set(a, off); off += a.length; }
  return out;
}
function num2binU8(v: bigint, len: bigint): Uint8Array {
  const buf = new Uint8Array(Number(len));
  let abs = v < 0n ? -v : v;
  for (let i = 0; i < Number(len) && abs > 0n; i++) { buf[i] = Number(abs & 0xffn); abs >>= 8n; }
  if (v < 0n) buf[Number(len) - 1] |= 0x80;
  return buf;
}
function hash160U8(data: Uint8Array): Uint8Array {
  const sha = createHash('sha256').update(data).digest();
  return new Uint8Array(createHash('ripemd160').update(sha).digest());
}
function hash256U8(data: Uint8Array): Uint8Array {
  const h1 = createHash('sha256').update(data).digest();
  return new Uint8Array(createHash('sha256').update(h1).digest());
}
function p2pkhOutput(satoshis: bigint, playerHex: string, prefixHex: string, suffixHex: string): Uint8Array {
  return catU8(num2binU8(satoshis, 8n), hexToU8(prefixHex), hash160U8(hexToU8(playerHex)), hexToU8(suffixHex));
}

const __dirname = dirname(fileURLToPath(import.meta.url));
const source = readFileSync(join(__dirname, 'TicTacToe.runar.ts'), 'utf8');

const PLAYER_X = ALICE.pubKey;
const PLAYER_O = BOB.pubKey;
const ZERO_PK = '00'.repeat(33);
const SIG_X = signTestMessage(ALICE.privKey);
const SIG_O = signTestMessage(BOB.privKey);
const BET_AMOUNT = 1000n;
const P2PKH_PREFIX = '1976a914';
const P2PKH_SUFFIX = '88ac';

function makeGame(overrides: Record<string, unknown> = {}) {
  return TestContract.fromSource(source, {
    playerX: PLAYER_X,
    betAmount: BET_AMOUNT,
    p2pkhPrefix: P2PKH_PREFIX,
    p2pkhSuffix: P2PKH_SUFFIX,
    playerO: ZERO_PK,
    c0: 0n, c1: 0n, c2: 0n,
    c3: 0n, c4: 0n, c5: 0n,
    c6: 0n, c7: 0n, c8: 0n,
    turn: 0n,
    status: 0n,
    ...overrides,
  });
}

function makePlayingGame(overrides: Record<string, unknown> = {}) {
  return makeGame({
    playerO: PLAYER_O,
    status: 1n,
    turn: 1n,
    ...overrides,
  });
}

describe('TicTacToe', () => {
  describe('join', () => {
    it('allows player O to join a waiting game', () => {
      const game = makeGame();
      // N-027: the input is player X's bet; O's join must add exactly the bet.
      game.setMockPreimage({ amount: BET_AMOUNT });
      game.setContinuationAmount(BET_AMOUNT * 2n);
      const result = game.call('join', { opponentPK: PLAYER_O, sig: SIG_O });
      expect(result.success).toBe(true);
      expect(game.state.playerO).toBe(PLAYER_O);
      expect(game.state.status).toBe(1n);
      expect(game.state.turn).toBe(1n);
    });

    it('rejects join when game is already playing', () => {
      const game = makePlayingGame();
      const result = game.call('join', { opponentPK: PLAYER_O, sig: SIG_O });
      expect(result.success).toBe(false);
    });

    it('rejects a join that does not pay exactly the bet (N-027)', () => {
      const game = makeGame();
      game.setMockPreimage({ amount: BET_AMOUNT });
      // Carrying the input forward unpaid passes F-024's `>= input` floor, not join's rule.
      for (const continuation of [BET_AMOUNT, BET_AMOUNT * 2n - 1n, BET_AMOUNT * 2n + 1n]) {
        game.setContinuationAmount(continuation);
        expect(game.call('join', { opponentPK: PLAYER_O, sig: SIG_O }).success).toBe(false);
      }
      expect(game.state.status).toBe(0n);
    });
  });

  describe('move', () => {
    it('allows player X to place a mark on an empty cell', () => {
      const game = makePlayingGame();
      const result = game.call('move', { position: 0n, player: PLAYER_X, sig: SIG_X });
      expect(result.success).toBe(true);
      expect(game.state.c0).toBe(1n);
      expect(game.state.turn).toBe(2n);
    });

    it('allows player O to place a mark on their turn', () => {
      const game = makePlayingGame({ turn: 2n });
      const result = game.call('move', { position: 4n, player: PLAYER_O, sig: SIG_O });
      expect(result.success).toBe(true);
      expect(game.state.c4).toBe(2n);
      expect(game.state.turn).toBe(1n);
    });

    it('rejects move on an occupied cell', () => {
      const game = makePlayingGame({ c0: 1n });
      const result = game.call('move', { position: 0n, player: PLAYER_X, sig: SIG_X });
      expect(result.success).toBe(false);
    });

    // A full board would leave no legal move, only a cancel signed by both players.
    it('accepts eight moves and rejects a ninth, which must go through a payout method', () => {
      const game = makePlayingGame();
      for (const [i, position] of [0n, 1n, 2n, 4n, 3n, 5n, 7n, 6n].entries()) {
        const [player, sig] = i % 2 === 0 ? [PLAYER_X, SIG_X] : [PLAYER_O, SIG_O];
        expect(game.call('move', { position, player, sig }).success).toBe(true);
      }
      expect(game.call('move', { position: 8n, player: PLAYER_X, sig: SIG_X }).success).toBe(false);
    });

    it('rejects move when game is not playing', () => {
      const game = makeGame();
      const result = game.call('move', { position: 0n, player: PLAYER_X, sig: SIG_X });
      expect(result.success).toBe(false);
    });

    it('tracks state across multiple moves', () => {
      const game = makePlayingGame();
      game.call('move', { position: 0n, player: PLAYER_X, sig: SIG_X });
      expect(game.state.c0).toBe(1n);
      expect(game.state.turn).toBe(2n);

      game.call('move', { position: 4n, player: PLAYER_O, sig: SIG_O });
      expect(game.state.c4).toBe(2n);
      expect(game.state.turn).toBe(1n);

      game.call('move', { position: 8n, player: PLAYER_X, sig: SIG_X });
      expect(game.state.c8).toBe(1n);
      expect(game.state.turn).toBe(2n);
    });
  });

  describe('moveAndWin', () => {
    it('succeeds when the move completes a row win', () => {
      const game = makePlayingGame({
        c0: 1n, c1: 1n,
        c3: 2n, c4: 2n,
        turn: 1n,
      });
      // Pre-compute the payout hash so extractOutputHash returns it.
      const payout = p2pkhOutput(BET_AMOUNT * 2n, PLAYER_X, P2PKH_PREFIX, P2PKH_SUFFIX);
      game.setMockPreimageBytes({ outputHash: hash256U8(payout) });
      const result = game.call('moveAndWin', { position: 2n, player: PLAYER_X, sig: SIG_X, changePKH: '00', changeAmount: 0n });
      if (!result.success) console.error('moveAndWin error:', result.error);
      expect(result.success).toBe(true);
    });
  });

  describe('moveAndTie', () => {
    it('succeeds when the board becomes full with no winner', () => {
      const game = makePlayingGame({
        c0: 1n, c1: 2n, c2: 1n,
        c3: 1n, c4: 1n, c5: 2n,
        c6: 2n, c7: 1n,
        turn: 2n,
      });
      // Pre-compute the tie payout hash (split between both players).
      const out1 = p2pkhOutput(BET_AMOUNT, PLAYER_X, P2PKH_PREFIX, P2PKH_SUFFIX);
      const out2 = p2pkhOutput(BET_AMOUNT, PLAYER_O, P2PKH_PREFIX, P2PKH_SUFFIX);
      game.setMockPreimageBytes({ outputHash: hash256U8(catU8(out1, out2)) });
      const result = game.call('moveAndTie', { position: 8n, player: PLAYER_O, sig: SIG_O, changePKH: '00', changeAmount: 0n });
      expect(result.success).toBe(true);
    });
  });

  // Terminal methods: the interpreter checks hash256(expected outputs) against
  // extractOutputHash(txPreimage), so each case pins that hash via
  // setMockPreimageBytes. A wrong payout (or a call that is not a genuine
  // win / tie) must fail, which is what makes the acceptance cases mean something.
  describe('moveAndWin payout and rule enforcement', () => {
    const winnableBoard = { c0: 1n, c1: 1n, c3: 2n, c4: 2n, turn: 1n };

    it('accepts the winner payout exactly as the contract computes it', () => {
      const game = makePlayingGame(winnableBoard);
      const payout = p2pkhOutput(BET_AMOUNT * 2n, PLAYER_X, P2PKH_PREFIX, P2PKH_SUFFIX);
      game.setMockPreimageBytes({ outputHash: hash256U8(payout) });
      const result = game.call('moveAndWin', { position: 2n, player: PLAYER_X, sig: SIG_X, changePKH: '00', changeAmount: 0n });
      expect(result.error).toBeUndefined();
      expect(result.success).toBe(true);
    });

    it('succeeds with a non-zero change output committed in the payout hash', () => {
      const game = makePlayingGame(winnableBoard);
      const changePkh = 'cd'.repeat(20);
      const payout = p2pkhOutput(BET_AMOUNT * 2n, PLAYER_X, P2PKH_PREFIX, P2PKH_SUFFIX);
      const change = catU8(num2binU8(500n, 8n), hexToU8(P2PKH_PREFIX), hexToU8(changePkh), hexToU8(P2PKH_SUFFIX));
      game.setMockPreimageBytes({ outputHash: hash256U8(catU8(payout, change)) });
      const result = game.call('moveAndWin', { position: 2n, player: PLAYER_X, sig: SIG_X, changePKH: changePkh, changeAmount: 500n });
      expect(result.error).toBeUndefined();
      expect(result.success).toBe(true);
    });

    it('rejects a payout that sends the pot to the loser', () => {
      const game = makePlayingGame(winnableBoard);
      const wrong = p2pkhOutput(BET_AMOUNT * 2n, PLAYER_O, P2PKH_PREFIX, P2PKH_SUFFIX);
      game.setMockPreimageBytes({ outputHash: hash256U8(wrong) });
      const result = game.call('moveAndWin', { position: 2n, player: PLAYER_X, sig: SIG_X, changePKH: '00', changeAmount: 0n });
      expect(result.success).toBe(false);
    });

    it('rejects a payout of less than the whole pot', () => {
      const game = makePlayingGame(winnableBoard);
      const wrong = p2pkhOutput(BET_AMOUNT, PLAYER_X, P2PKH_PREFIX, P2PKH_SUFFIX);
      game.setMockPreimageBytes({ outputHash: hash256U8(wrong) });
      const result = game.call('moveAndWin', { position: 2n, player: PLAYER_X, sig: SIG_X, changePKH: '00', changeAmount: 0n });
      expect(result.success).toBe(false);
    });

    it('rejects a move that does not complete a line, even with the matching payout', () => {
      const game = makePlayingGame(winnableBoard);
      const payout = p2pkhOutput(BET_AMOUNT * 2n, PLAYER_X, P2PKH_PREFIX, P2PKH_SUFFIX);
      game.setMockPreimageBytes({ outputHash: hash256U8(payout) });
      const result = game.call('moveAndWin', { position: 8n, player: PLAYER_X, sig: SIG_X, changePKH: '00', changeAmount: 0n });
      expect(result.success).toBe(false);
    });
  });

  describe('moveAndTie payout and rule enforcement', () => {
    const tieBoard = {
      c0: 1n, c1: 2n, c2: 1n,
      c3: 1n, c4: 1n, c5: 2n,
      c6: 2n, c7: 1n,
      turn: 2n,
    };
    const splitHash = () => {
      const out1 = p2pkhOutput(BET_AMOUNT, PLAYER_X, P2PKH_PREFIX, P2PKH_SUFFIX);
      const out2 = p2pkhOutput(BET_AMOUNT, PLAYER_O, P2PKH_PREFIX, P2PKH_SUFFIX);
      return hash256U8(catU8(out1, out2));
    };

    it('accepts the even split on a genuine tie', () => {
      const game = makePlayingGame(tieBoard);
      game.setMockPreimageBytes({ outputHash: splitHash() });
      const result = game.call('moveAndTie', { position: 8n, player: PLAYER_O, sig: SIG_O, changePKH: '00', changeAmount: 0n });
      expect(result.error).toBeUndefined();
      expect(result.success).toBe(true);
    });

    it('rejects a payout that gives the whole pot to one player', () => {
      const game = makePlayingGame(tieBoard);
      const wrong = p2pkhOutput(BET_AMOUNT * 2n, PLAYER_X, P2PKH_PREFIX, P2PKH_SUFFIX);
      game.setMockPreimageBytes({ outputHash: hash256U8(wrong) });
      const result = game.call('moveAndTie', { position: 8n, player: PLAYER_O, sig: SIG_O, changePKH: '00', changeAmount: 0n });
      expect(result.success).toBe(false);
    });

    it('rejects a final move that wins the game when called as a tie', () => {
      // X (turn 1) filling the last cell at 8 completes the 0-4-8 diagonal, so this is a win, not a tie.
      const game = makePlayingGame({
        c0: 1n, c1: 2n, c2: 2n,
        c3: 2n, c4: 1n, c5: 1n,
        c6: 2n, c7: 1n,
        turn: 1n,
      });
      game.setMockPreimageBytes({ outputHash: splitHash() });
      const result = game.call('moveAndTie', { position: 8n, player: PLAYER_X, sig: SIG_X, changePKH: '00', changeAmount: 0n });
      expect(result.success).toBe(false);
    });
  });

  describe('cancelBeforeJoin', () => {
    it('refunds the bet to player X', () => {
      const game = makeGame();
      const refund = p2pkhOutput(BET_AMOUNT, PLAYER_X, P2PKH_PREFIX, P2PKH_SUFFIX);
      game.setMockPreimageBytes({ outputHash: hash256U8(refund) });
      const result = game.call('cancelBeforeJoin', { sig: SIG_X, changePKH: '00', changeAmount: 0n });
      expect(result.error).toBeUndefined();
      expect(result.success).toBe(true);
    });

    it('rejects a refund of the wrong amount', () => {
      const game = makeGame();
      const wrong = p2pkhOutput(BET_AMOUNT * 2n, PLAYER_X, P2PKH_PREFIX, P2PKH_SUFFIX);
      game.setMockPreimageBytes({ outputHash: hash256U8(wrong) });
      const result = game.call('cancelBeforeJoin', { sig: SIG_X, changePKH: '00', changeAmount: 0n });
      expect(result.success).toBe(false);
    });
  });

  describe('cancel', () => {
    const refundHash = () => hash256U8(catU8(
      p2pkhOutput(BET_AMOUNT, PLAYER_X, P2PKH_PREFIX, P2PKH_SUFFIX),
      p2pkhOutput(BET_AMOUNT, PLAYER_O, P2PKH_PREFIX, P2PKH_SUFFIX),
    ));

    it('refunds each player their bet when both sign', () => {
      const game = makePlayingGame();
      game.setMockPreimageBytes({ outputHash: refundHash() });
      const result = game.call('cancel', { sigX: SIG_X, sigO: SIG_O, changePKH: '00', changeAmount: 0n });
      expect(result.error).toBeUndefined();
      expect(result.success).toBe(true);
    });

    it('rejects a cancel that pays the whole pot to one player', () => {
      const game = makePlayingGame();
      const wrong = p2pkhOutput(BET_AMOUNT * 2n, PLAYER_X, P2PKH_PREFIX, P2PKH_SUFFIX);
      game.setMockPreimageBytes({ outputHash: hash256U8(wrong) });
      const result = game.call('cancel', { sigX: SIG_X, sigO: SIG_O, changePKH: '00', changeAmount: 0n });
      expect(result.success).toBe(false);
    });

    it('rejects a cancel with a valid refund hash but one missing signature', () => {
      const game = makePlayingGame();
      game.setMockPreimageBytes({ outputHash: refundHash() });
      // Player X's signature in both slots: the sigO slot is checked against playerO.
      const result = game.call('cancel', { sigX: SIG_X, sigO: SIG_X, changePKH: '00', changeAmount: 0n });
      expect(result.success).toBe(false);
    });
  });

  describe('full game flow', () => {
    it('plays through join + moves + X wins top row', () => {
      const game = makeGame();
      game.setMockPreimage({ amount: BET_AMOUNT });
      game.setContinuationAmount(BET_AMOUNT * 2n); // N-027: O pays the bet
      const joinResult = game.call('join', { opponentPK: PLAYER_O, sig: SIG_O });
      expect(joinResult.success).toBe(true);
      game.setContinuationAmount(undefined);
      expect(game.state.status).toBe(1n);

      // X@0, O@3, X@1, O@4 — set up X to win with position 2 (top row)
      game.call('move', { position: 0n, player: PLAYER_X, sig: SIG_X });
      expect(game.state.c0).toBe(1n);

      game.call('move', { position: 3n, player: PLAYER_O, sig: SIG_O });
      expect(game.state.c3).toBe(2n);

      game.call('move', { position: 1n, player: PLAYER_X, sig: SIG_X });
      expect(game.state.c1).toBe(1n);

      game.call('move', { position: 4n, player: PLAYER_O, sig: SIG_O });
      expect(game.state.c4).toBe(2n);
      expect(game.state.turn).toBe(1n); // X's turn

      // X plays position 2 to win top row (0,1,2).
      // Pre-compute payout hash so extractOutputHash returns the right value.
      const payout = p2pkhOutput(BET_AMOUNT * 2n, PLAYER_X, P2PKH_PREFIX, P2PKH_SUFFIX);
      game.setMockPreimageBytes({ outputHash: hash256U8(payout) });
      const winResult = game.call('moveAndWin', { position: 2n, player: PLAYER_X, sig: SIG_X, changePKH: '00', changeAmount: 0n });
      expect(winResult.success).toBe(true);
    });
  });
});
