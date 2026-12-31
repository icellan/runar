// F-0077: the browser's "provably fair" check must walk the committed deck in
// the order the server actually deals it (main.go):
//   handleDeal   — two cards to each seat in seat order (deck[2i], deck[2i+1]),
//                  then two to the dealer (deck[2N], deck[2N+1]);
//   handleAction — hits come next, seat by seat (findNextActivePlayer only
//                  ever moves forward), one card per hit from DeckPosition;
//   handleDealer — dealer hits last.
// The verifier used to flatten whole hands (player 0's hand, player 1's hand,
// ..., dealer) onto consecutive deck positions, so an honest round with any
// hit reported VERIFICATION FAILED.
//
// What this proves: dealtCardChecks (static/deal-order.js, the function the
// page calls) assigns every card in the audit to the deck position the server
// drew it from, for rounds with player and dealer hits, and still flags a
// card that is not the committed card at its position, or a truncated deck.
// What it does not prove: the audit fixtures below are written by hand to
// follow main.go's deal order; they are not produced by running the Go
// handlers (handleDeal needs a regtest node). The page wiring is checked
// only textually (index.html loads the script and calls it); the guarded
// `d.expected` display in runVerify is not executed.
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import vm from 'node:vm';

type Card = { rank: number; suit: number };
type Check = { pos: number; expected: Card | undefined; actual: Card | undefined; who: string };

const src = readFileSync(resolve(__dirname, 'static/deal-order.js'), 'utf8');
const ctx: Record<string, unknown> = {};
vm.runInNewContext(src, ctx);
const dealtCardChecks = ctx.dealtCardChecks as (a: unknown) => Check[];

const ok = (c: Check) =>
  !!c.expected && !!c.actual && c.expected.rank === c.actual.rank && c.expected.suit === c.actual.suit;

// A committed deck where every card is distinct and easy to read back.
const deck: Card[] = Array.from({ length: 20 }, (_, i) => ({ rank: (i % 13) + 1, suit: Math.floor(i / 13) }));

describe('F-0077 blackjack dealt-card order', () => {
  it('1 player hits once: hand = deck[0],deck[1],deck[4]; dealer = deck[2],deck[3]', () => {
    const audit = {
      deckOrder: deck,
      players: [{ name: 'P1', hand: [deck[0], deck[1], deck[4]] }],
      dealerHand: [deck[2], deck[3]],
    };
    const checks = dealtCardChecks(audit);
    expect(checks).toHaveLength(5);
    expect(checks.every(ok)).toBe(true);
    const byPos = Object.fromEntries(checks.map((c) => [c.pos, c.who]));
    expect(byPos).toEqual({ 0: 'P1', 1: 'P1', 2: 'Dealer', 3: 'Dealer', 4: 'P1' });
  });

  it('3 players, hits by seats 0 and 2, dealer hits twice', () => {
    // Initial: P1 0,1  P2 2,3  P3 4,5  Dealer 6,7
    // Hits:    P1 8,9  P3 10   Dealer 11,12
    const audit = {
      deckOrder: deck,
      players: [
        { name: 'P1', hand: [deck[0], deck[1], deck[8], deck[9]] },
        { name: 'P2', hand: [deck[2], deck[3]] },
        { name: 'P3', hand: [deck[4], deck[5], deck[10]] },
      ],
      dealerHand: [deck[6], deck[7], deck[11], deck[12]],
    };
    const checks = dealtCardChecks(audit);
    expect(checks).toHaveLength(13);
    expect(checks.every(ok)).toBe(true);
    expect([...checks.map((c) => c.pos)].sort((a, b) => a - b)).toEqual(Array.from({ length: 13 }, (_, i) => i));
  });

  it('flags a hit card that is not the committed card at its draw position', () => {
    // Hand-by-hand order (the old verifier's model): P1's hit taken from deck[2].
    const audit = {
      deckOrder: deck,
      players: [{ name: 'P1', hand: [deck[0], deck[1], deck[2]] }],
      dealerHand: [deck[3], deck[4]],
    };
    const checks = dealtCardChecks(audit);
    expect(checks.every(ok)).toBe(false);
  });

  it('flags an honest-shaped hit round whose committed deck had two cards swapped', () => {
    const tampered = deck.slice();
    [tampered[4], tampered[5]] = [tampered[5]!, tampered[4]!];
    const audit = {
      deckOrder: tampered,
      players: [{ name: 'P1', hand: [deck[0], deck[1], deck[4]] }],
      dealerHand: [deck[2], deck[3], deck[5]],
    };
    const checks = dealtCardChecks(audit);
    expect(checks.filter((c) => !ok(c)).map((c) => c.pos).sort()).toEqual([4, 5]);
  });

  it('index.html loads deal-order.js and no longer walks the deck hand by hand', () => {
    const html = readFileSync(resolve(__dirname, 'static/index.html'), 'utf8');
    expect(html).toContain('<script src="/static/deal-order.js"></script>');
    expect(html).toContain('dealtCardChecks(a)');
    expect(html).not.toContain('deckOrder[cardsDealt.length]');
  });

  it('flags cards past the end of the committed deck instead of throwing', () => {
    const audit = {
      deckOrder: deck.slice(0, 4),
      players: [{ name: 'P1', hand: [deck[0], deck[1], deck[4]] }],
      dealerHand: [deck[2], deck[3]],
    };
    const checks = dealtCardChecks(audit);
    expect(checks.find((c) => c.pos === 4)?.expected).toBeUndefined();
    expect(checks.every(ok)).toBe(false);
  });
});
