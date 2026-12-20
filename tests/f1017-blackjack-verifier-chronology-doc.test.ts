/**
 * F-1017 (CX-DOC-097): the Blackjack fairness verifier told the user that
 * matching the recomputed deck hash against the commitment transaction "proves
 * the deck order was locked in before the game started", and called the
 * commitment transaction "broadcast before cards were dealt".
 *
 * What the check does: `runVerify` fetches the commitment transaction through
 * the app's own /api/tx RPC proxy, extracts the OP_RETURN payload, and sets
 * `chainMatch` from string equality with the locally computed SHA-256. It never
 * reads the transaction's confirmation count or block, and nothing in the
 * audit data orders the commitment against the deal. Equality shows that the
 * revealed salt and deck hash to the committed value; it cannot show when that
 * value was committed, and an unconfirmed transaction of unknown ordering would
 * produce the same "Match: YES".
 *
 * Proves: in static/index.html the chronology claims are gone, the hash step
 * says it shows hash consistency only and does not prove the commitment preceded
 * play (naming what ordering would need), and the page reports the commitment
 * transaction's confirmation count next to the comparison, so a reader can see
 * an unconfirmed commitment instead of a bare YES.
 * Does not prove: that the page behaves as described in a browser (it was not
 * run), or anything about the server's deal order (covered by deal-order.js).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const html = readFileSync(
  join(ROOT, 'examples/end2end-example/webapp-blackjack/static/index.html'),
  'utf8',
);
const verifier = html.slice(html.indexOf('async runVerify()'), html.indexOf('async fetchTx('));

describe('F-1017: the Blackjack verifier does not claim commitment chronology from hash equality', () => {
  it('found the verifier body', () => {
    expect(verifier.length).toBeGreaterThan(1000);
  });

  it('no chronology claim remains', () => {
    expect(verifier).not.toMatch(/This proves the deck order was locked in before the game started/);
    expect(verifier).not.toMatch(/BEFORE cards were dealt/);
    expect(verifier).not.toMatch(/broadcast before cards were dealt/);
    expect(verifier).not.toMatch(/pre-committed deck sequence/);
  });

  it('the hash step says it shows hash consistency only and what ordering would need', () => {
    expect(verifier).toMatch(/This shows hash consistency only: it does not prove the commitment preceded play/);
    expect(verifier).toMatch(/Ordering also needs that transaction confirmed and its block compared with the deal/);
  });

  it('the commitment transaction confirmation count is shown next to the comparison', () => {
    expect(verifier).toMatch(/commitConfirmations = tx\.confirmations/);
    expect(verifier).toMatch(/'\\nCommitment confirmations: '/);
  });
});
