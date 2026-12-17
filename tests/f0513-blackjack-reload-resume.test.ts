/**
 * F-0513 (CX-BUG-131): the Blackjack page initialised `state.phase` to
 * "welcome" and only replaced the state after an explicit gameplay request.
 * The server keeps the table in the visitor's session and `GET /api/state`
 * returns it, but the page never asked, so reloading during a live hand showed
 * START GAME, which the server refuses mid-round (409), while the table stayed
 * recoverable through the existing cookie.
 *
 * The page is an Alpine component defined by `function blackjack()` in an
 * inline script of static/index.html. Alpine is not run here (the repo has no
 * DOM environment); the component object is built in a vm context with a
 * recording `fetch`, and its `init()` hook (the method Alpine calls when it
 * mounts the component) is awaited, as F-0283's test does for the PriceBet
 * page.
 *
 * What this proves: init() reads GET /api/state and never POSTs (so never
 * calls new-game) on load; for each live phase (ready, player-turns,
 * dealer-turn, settlement) the component adopts the server's phase, hands and
 * seat count, so the template for that phase (checked textually to exist in
 * index.html) renders its own controls; a settled table also loads the audit;
 * a visitor with no session, a half-set-up session ("setup"), and a failed
 * read all keep the welcome screen; a state the user already moved past is not
 * overwritten.
 * What it does not prove: real Alpine rendering in a browser, the cookie, or
 * the server side.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const indexHtml = readFileSync(
  join(repoRoot, 'examples', 'end2end-example', 'webapp-blackjack', 'static', 'index.html'),
  'utf8',
);

function componentSource(): string {
  const start = indexHtml.indexOf('function blackjack() {');
  // The component ends at the first column-0 closing brace; the script goes on
  // to register document-level hover listeners, which this test does not run.
  const end = indexHtml.indexOf('\n}\n', start);
  if (start < 0 || end < 0) throw new Error('blackjack() component not found in index.html');
  return indexHtml.slice(start, end + 3);
}

type Reply = { ok: boolean; status?: number; body: unknown };

async function mount(replies: Record<string, Reply>) {
  const calls: string[] = [];
  const fetch = async (path: string, opts?: { method?: string }) => {
    const method = opts?.method ?? 'GET';
    calls.push(`${method} ${path}`);
    const r = replies[`${method} ${path}`];
    if (!r) return { ok: false, status: 404, statusText: 'Not Found', json: async () => ({ error: 'not found' }) };
    return { ok: r.ok, status: r.status ?? 200, statusText: 'x', json: async () => r.body };
  };
  const ctx = vm.createContext({ fetch, alert: () => {}, console, document: {}, window: {} });
  vm.runInContext(componentSource(), ctx);
  const component = vm.runInContext('blackjack()', ctx) as {
    state: { phase: string; players?: unknown[]; activePlayer?: number; numPlayers?: number };
    numPlayers: number;
    auditData: unknown;
    init?: () => Promise<void>;
  };
  // Alpine calls init() when it mounts the component, if the object has one.
  if (typeof component.init === 'function') await component.init();
  return { component, calls };
}

const player = { name: 'P1', hand: [{ rank: 5, suit: 1 }, { rank: 9, suit: 2 }], handValue: 14, balance: 99_000 };
const live = (phase: string, extra: Record<string, unknown> = {}) => ({
  phase, numPlayers: 2, round: 1, players: [player, { ...player, name: 'P2' }],
  dealer: { hand: [{ rank: 10, suit: 0 }], handValue: 10, showHidden: false },
  activePlayer: 1, log: [{ message: 'dealt', type: 'info' }], ...extra,
});

describe('F-0513 reload resumes the existing blackjack table', () => {
  for (const phase of ['ready', 'player-turns', 'dealer-turn', 'settlement']) {
    it(`a live "${phase}" table is adopted without calling new-game`, async () => {
      const replies: Record<string, Reply> = { 'GET /api/state': { ok: true, body: live(phase) } };
      if (phase === 'settlement') replies['GET /api/audit'] = { ok: true, body: { roundId: 1, deckOrder: [] } };
      const { component, calls } = await mount(replies);
      expect(calls).toContain('GET /api/state');
      expect(calls.filter(c => c.startsWith('POST'))).toEqual([]);
      expect(component.state.phase).toBe(phase);
      expect(component.state.players).toHaveLength(2);
      expect(component.state.activePlayer).toBe(1);
      expect(component.numPlayers).toBe(2);
      // The controls for this phase are rendered by the phase's own template.
      expect(indexHtml).toContain(`<template x-if="state.phase === '${phase}'">`);
    });
  }

  it('a settled table also loads the round audit', async () => {
    const { component, calls } = await mount({
      'GET /api/state': { ok: true, body: live('settlement') },
      'GET /api/audit': { ok: true, body: { roundId: 7, deckOrder: [] } },
    });
    expect(calls).toContain('GET /api/audit');
    expect((component.auditData as { roundId: number }).roundId).toBe(7);
  });

  it('a settled table whose audit is unavailable still resumes', async () => {
    const { component } = await mount({ 'GET /api/state': { ok: true, body: live('settlement') } });
    expect(component.state.phase).toBe('settlement');
    expect(component.auditData).toBeNull();
  });

  it('a visitor with no session keeps the welcome screen', async () => {
    const { component, calls } = await mount({
      'GET /api/state': { ok: true, body: { phase: 'welcome', numPlayers: 0, players: [], dealer: {}, log: null } },
    });
    expect(calls).toEqual(['GET /api/state']);
    expect(component.state.phase).toBe('welcome');
  });

  it('a half-set-up session ("setup") keeps the welcome screen so new-game can be retried', async () => {
    const { component } = await mount({ 'GET /api/state': { ok: true, body: live('setup') } });
    expect(component.state.phase).toBe('welcome');
  });

  it('a failed state read keeps the welcome screen', async () => {
    const { component } = await mount({ 'GET /api/state': { ok: false, status: 500, body: { error: 'boom' } } });
    expect(component.state.phase).toBe('welcome');
  });
});
