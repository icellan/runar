/**
 * F-0283 (CX-BUG-118): the PriceBet page always opened on the "Initialize
 * Game" screen. The server keeps the round in the visitor's session and
 * `GET /api/state` returns it, but the browser never asked, so a reload in the
 * middle of a round hid the game, and the visible Initialize button then ran
 * into the server's deliberate mid-round guard.
 *
 * app.js is a plain script and the repo has no DOM environment, so the whole
 * file is run in a vm context with a small `document` stub (whose initial
 * `hidden` classes are read from the real static/index.html) and a recording
 * `fetch`.
 *
 * What this proves: on load the page reads GET /api/state and never POSTs
 * /api/init when the server already holds a session; a deployed round shows the
 * game screen, the Reveal control and the round's threshold and balances; a
 * betting round shows the bet buttons; a completed round shows the result and
 * Next Round; a visitor with no session still sees the Initialize screen.
 * What it does not prove: anything in a real browser, the cookie handling, or
 * the server side (examples/end2end-example/webapp session tests).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const staticDir = join(repoRoot, 'examples', 'end2end-example', 'webapp', 'static');
const appJs = readFileSync(join(staticDir, 'app.js'), 'utf8');
const indexHtml = readFileSync(join(staticDir, 'index.html'), 'utf8');

class StubEl {
  classes = new Set<string>();
  private text = '';
  // Like the DOM, assigning a number stores its string form.
  get textContent() { return this.text; }
  set textContent(v: unknown) { this.text = String(v); }
  innerHTML = '';
  className = '';
  scrollTop = 0;
  scrollHeight = 0;
  value = '';
  children: StubEl[] = [];
  classList = {
    add: (...c: string[]) => c.forEach(x => this.classes.add(x)),
    remove: (...c: string[]) => c.forEach(x => this.classes.delete(x)),
    contains: (c: string) => this.classes.has(c),
  };
  get firstChild() { return this.children[0] ?? null; }
  appendChild(c: StubEl) { this.children.push(c); return c; }
  removeChild(c: StubEl) { this.children = this.children.filter(x => x !== c); return c; }
}

function makeDocument() {
  const els = new Map<string, StubEl>();
  // Initial classes come from the real markup: id="x" class="a b".
  for (const m of indexHtml.matchAll(/<[a-z0-9]+[^>]*\bid="([^"]+)"[^>]*>/gi)) {
    const el = new StubEl();
    const cls = m[0].match(/\bclass="([^"]*)"/);
    if (cls) cls[1].split(/\s+/).filter(Boolean).forEach(c => el.classes.add(c));
    els.set(m[1], el);
  }
  const document = {
    getElementById: (id: string) => els.get(id) ?? (els.set(id, new StubEl()), els.get(id)!),
    createElement: () => new StubEl(),
    createTextNode: (t: string) => Object.assign(new StubEl(), { textContent: t }),
  };
  return { els, document };
}

async function loadPage(serverState: Record<string, unknown>) {
  const { els, document } = makeDocument();
  const calls: string[] = [];
  const fetch = async (path: string, opts?: { method?: string }) => {
    const method = opts?.method ?? 'GET';
    calls.push(`${method} ${path}`);
    if (method === 'GET' && path === '/api/state') {
      return { ok: true, json: async () => serverState };
    }
    return { ok: true, json: async () => ({ ...serverState, phase: 'betting', round: 2, threshold: 7 }) };
  };
  const ctx = vm.createContext({
    document, fetch, console, alert: () => {},
    setInterval: () => 0, clearInterval: () => {}, setTimeout, clearTimeout,
    window: {},
  });
  vm.runInContext(appJs, ctx);
  for (let i = 0; i < 20; i++) await new Promise(r => setImmediate(r));
  const hidden = (id: string) => els.get(id)!.classes.has('hidden');
  return { calls, els, hidden };
}

const baseState = {
  inited: true, round: 3, threshold: 42, aliceBalance: 99_990_000, bobBalance: 100_010_000,
  aliceBet: '', bobBet: '', history: [] as unknown[], log: [] as unknown[],
};

describe('F-0283 reload resumes the existing round', () => {
  it('a deployed round shows the game and the Reveal control without initializing', async () => {
    const page = await loadPage({ ...baseState, phase: 'deployed', aliceBet: 'over', bobBet: 'under' });
    expect(page.calls).toContain('GET /api/state');
    expect(page.calls.filter(c => c.startsWith('POST'))).toEqual([]);
    expect(page.hidden('game-screen')).toBe(false);
    expect(page.hidden('init-screen')).toBe(true);
    expect(page.hidden('reveal-area')).toBe(false);
    expect(page.els.get('threshold-value')!.textContent).toBe('42');
    expect(page.els.get('round-number')!.textContent).toBe('3');
    expect(page.els.get('alice-sats')!.textContent).not.toBe('0');
  });

  it('a betting round shows Alice\'s bet buttons', async () => {
    const page = await loadPage({ ...baseState, phase: 'betting' });
    expect(page.calls.filter(c => c.startsWith('POST'))).toEqual([]);
    expect(page.hidden('game-screen')).toBe(false);
    expect(page.hidden('alice-buttons')).toBe(false);
    expect(page.hidden('reveal-area')).toBe(true);
  });

  it('a completed round shows the result and Next Round', async () => {
    const page = await loadPage({
      ...baseState, phase: 'complete', aliceBet: 'over', bobBet: 'under',
      history: [{ round: 3, threshold: 42, oracle: 77, winner: 'alice' }],
    });
    expect(page.calls.filter(c => c.startsWith('POST'))).toEqual([]);
    expect(page.hidden('game-screen')).toBe(false);
    expect(page.hidden('result-area')).toBe(false);
    expect(page.hidden('reveal-area')).toBe(true);
    expect(page.els.get('oracle-box')!.textContent).toBe('77');
  });

  it('a visitor with no session still sees the Initialize screen', async () => {
    const page = await loadPage({ phase: 'init', inited: false, log: [] });
    expect(page.calls).toEqual(['GET /api/state']);
    expect(page.hidden('init-screen')).toBe(false);
    expect(page.hidden('game-screen')).toBe(true);
  });
});
