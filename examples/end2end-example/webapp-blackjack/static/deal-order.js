// Pairs every card in a round's audit with the committed deck position the
// server drew it from, in the server's deal order (main.go):
//   handleDeal   - two cards per seat in seat order (deck[2i], deck[2i+1]),
//                  then two to the dealer (deck[2N], deck[2N+1]);
//   handleAction - player hits, seat by seat (turns only move forward);
//   handleDealer - dealer hits last.
// A card that is missing, or past the end of deckOrder, gets an undefined
// side, which the caller reports as a mismatch (F-0077).
function dealtCardChecks(a) {
  const deckOrder = a.deckOrder;
  const players = a.players;
  const checks = [];
  if (!deckOrder || !players) return checks;
  const dealer = a.dealerHand || [];
  const n = players.length;
  const at = (pos, actual, who) => checks.push({ pos: pos, expected: deckOrder[pos], actual: actual, who: who });

  players.forEach((p, i) => {
    const hand = p.hand || [];
    at(2 * i, hand[0], p.name);
    at(2 * i + 1, hand[1], p.name);
  });
  at(2 * n, dealer[0], 'Dealer');
  at(2 * n + 1, dealer[1], 'Dealer');

  let next = 2 * n + 2;
  for (const p of players) {
    for (const c of (p.hand || []).slice(2)) at(next++, c, p.name);
  }
  for (const c of dealer.slice(2)) at(next++, c, 'Dealer');
  return checks;
}
