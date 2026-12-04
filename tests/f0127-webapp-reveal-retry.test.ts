/**
 * F-0127 (CX-BUG-111), client half: when a reveal fails, the PriceBet server
 * now keeps the committed settlement and answers "reveal again to retry".
 * `revealOracle` in static/app.js hid the reveal button before calling the
 * server and never showed it again on failure, so the user could not retry
 * from the page.
 *
 * Same harness as r214-playground-shows-ir.test.ts: app.js is a plain script
 * and the repo has no DOM environment, so `revealOracle` is extracted, given a
 * minimal `document` stub and an `api` that rejects, and CALLED.
 *
 * What this proves: after a failed reveal, `reveal-area` is visible again, so
 * the user can reveal again; on a successful reveal it stays hidden.
 * What it does not prove: anything in a real browser, or the server side
 * (covered by examples/end2end-example/webapp/settle_retry_test.go).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const appJsPath = join(repoRoot, 'examples', 'end2end-example', 'webapp', 'static', 'app.js');

function extractFunction(source: string, signature: string): string {
  const start = source.indexOf(signature);
  if (start === -1) throw new Error(`${signature} not found in app.js`);
  let depth = 0;
  for (let i = source.indexOf('{', start); i < source.length; i++) {
    if (source[i] === '{') depth++;
    else if (source[i] === '}') {
      depth--;
      if (depth === 0) return source.slice(start, i + 1);
    }
  }
  throw new Error(`${signature} is not brace-balanced in app.js`);
}

class StubClassList {
  private set = new Set<string>();
  add(...c: string[]) { c.forEach(x => this.set.add(x)); }
  remove(...c: string[]) { c.forEach(x => this.set.delete(x)); }
  contains(c: string) { return this.set.has(c); }
}

function makeDocument() {
  const els = new Map<string, { classList: StubClassList; textContent: string; className: string }>();
  return {
    els,
    document: {
      getElementById(id: string) {
        if (!els.has(id)) els.set(id, { classList: new StubClassList(), textContent: '', className: '' });
        return els.get(id)!;
      },
    },
  };
}

async function runReveal(api: () => Promise<unknown>) {
  const source = readFileSync(appJsPath, 'utf8');
  const fn = extractFunction(source, 'async function revealOracle(');
  const { els, document } = makeDocument();
  const noop = () => {};
  const factory = new Function(
    'document', 'api', 'setLoading', 'setStatus', 'updateBalances', 'renderLog', 'setInterval',
    `let busy = false; let state = null; ${fn}; return revealOracle;`,
  );
  const revealOracle = factory(
    document, api, noop, noop, noop, noop,
    (cb: () => void) => setInterval(cb, 0),
  ) as () => Promise<void>;
  await revealOracle();
  return els;
}

describe('F-0127: a failed reveal can be retried from the page', () => {
  it('shows the reveal button again after the server refuses the reveal', async () => {
    const els = await runReveal(() =>
      Promise.reject(new Error('mine: stub (settle tx abc is broadcast; reveal again to finish this round)')));
    expect(els.get('reveal-area')!.classList.contains('hidden'),
      'reveal-area stayed hidden after a failed reveal: the user cannot reveal again').toBe(false);
  });

  it('keeps the reveal button hidden after a successful reveal', async () => {
    const els = await runReveal(() => Promise.resolve({
      oracle: 70, winner: 'alice', spendTx: 'ab',
      state: { history: [{ threshold: 50 }] },
    }));
    expect(els.get('reveal-area')!.classList.contains('hidden')).toBe(true);
  });
});
