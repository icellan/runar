/**
 * F-0837: the blackjack demo's README and UI called the game "provably fair"
 * and "trustless" and said the deck, salt and txids are "published on-chain
 * for independent verification". The code says otherwise
 * (examples/end2end-example/webapp-blackjack):
 *  - main.go handleNewGame creates the house wallet, every player wallet and
 *    the oracle's Rabin key pair (two 130-bit primes) in one server process;
 *  - deck.go NewShuffledDeck shuffles with crypto/rand and takes no client
 *    input; only SHA-256(salt|deck) is published (an OP_RETURN, handleDeal);
 *    the deck and salt are returned by /api/audit;
 *  - BlackjackBet.runar.ts settleLoss needs only the oracle's Rabin signature
 *    plus the house signature, and no settle method checks the gameplay;
 *  - the VERIFY flow reads the audit data (/api/audit) and the commit tx
 *    (/api/tx, a proxy to the node RPC) from that same server.
 *
 * Proves: while the shuffle takes no client entropy, neither the README nor
 * the page says "trustless" or "provably fair"; the README names who holds
 * each key, says what the commitment does and does not prove, and no longer
 * says the deck and salt are on-chain; the verifier copy says it reads from
 * the same server and no longer announces "DECK INTEGRITY VERIFIED".
 * Does not prove: that the prose is complete, or anything about the
 * contract/server design (client entropy, an independent oracle key are
 * separate design changes, not made here).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const APP = 'examples/end2end-example/webapp-blackjack';
const read = (p: string) => readFileSync(join(ROOT, APP, p), 'utf8');
const flat = (s: string) => s.replace(/\s+/g, ' ');
const readme = flat(read('README.md'));
const page = flat(read('static/index.html'));

const shuffleTakesClientEntropy = !/func NewShuffledDeck\(\)/.test(read('deck.go'));

describe('F-0837: blackjack demo trust claims', () => {
  it('anchors: the code facts the prose relies on still hold', () => {
    expect(read('deck.go')).toMatch(/func NewShuffledDeck\(\)/);
    expect(read('main.go')).toMatch(/GenerateRabinKeyPair\(\)/);
    expect(read('BlackjackBet.runar.ts')).toMatch(/public settleLoss\([^)]*houseSig/);
    expect(read('main.go')).toMatch(/HandleFunc\("\/api\/tx"/);
  });

  for (const [name, text] of [['README.md', readme], ['static/index.html', page]] as const) {
    it(`${name} does not claim "trustless" or "provably fair" while the shuffle has no client entropy`, () => {
      if (shuffleTakesClientEntropy) return;
      expect(text).not.toMatch(/trustless/i);
      expect(text).not.toMatch(/provably[- ]fair/i);
    });
  }

  it('README does not say the deck and salt are published on-chain', () => {
    expect(readme).not.toMatch(/deck order, salt,? and all transaction IDs are published on-chain/i);
    expect(readme).not.toMatch(/independent verification/i);
  });

  it('README has a trust-model section naming who holds each key', () => {
    expect(readme).toMatch(/## Trust model/);
    expect(readme).toMatch(/same server process/i);
    expect(readme).toMatch(/house (private )?key/i);
    expect(readme).toMatch(/every player's private key/i);
    expect(readme).toMatch(/oracle'?s? (Rabin )?(private )?key/i);
  });

  it('README says what the settlement and the commitment do and do not prove', () => {
    expect(readme).toMatch(/settleLoss/);
    expect(readme).toMatch(/does not check (the )?(cards|gameplay|play)/i);
    expect(readme).toMatch(/does not prove (that )?the shuffle was fair/i);
    expect(readme).toMatch(/no player input|no input from the player/i);
  });

  it('the verifier page says its data comes from the same server and does not claim integrity is verified', () => {
    expect(page).not.toMatch(/DECK INTEGRITY VERIFIED/);
    expect(page).toMatch(/same server/i);
    expect(page).toMatch(/does not prove (that )?the shuffle was fair/i);
  });
});
