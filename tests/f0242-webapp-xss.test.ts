/**
 * F-0242 (AG-BUG-070 part 1, x-html / innerHTML half): both end-to-end webapps
 * put strings into the DOM as HTML.
 *
 * - Blackjack (static/index.html): the verifier panel rendered
 *   `x-html="step.detailHtml || step.detail"`. `detail` is built from the audit
 *   data, an on-chain OP_RETURN read back through /api/tx, and a fetch error
 *   message, none of which are escaped. `detailHtml` is never set anywhere, so
 *   the expression was always the raw string.
 * - PriceBet (static/app.js): setLoading, renderLog and showBetChoice assigned
 *   server-supplied strings (log message, txid, entry type, bet choice) to
 *   innerHTML.
 *
 * The fix renders those strings as text (x-text / textContent). The two
 * remaining Blackjack x-html sinks go through syntaxHighlight, which escapes
 * &, < and > first; that is asserted here by running the page's own functions
 * on an attack payload, and the sinks are pinned to an allowlist.
 *
 * What this proves: with a markup payload in a log entry, a loading message, a
 * bet choice, an audit field or an OP_RETURN push, no markup reaches an
 * innerHTML assignment or an x-html sink unescaped, and the text is shown
 * literally. It also pins the x-html sinks of the Blackjack page to the two
 * escaping ones.
 * What it does not prove: anything in a real browser or Alpine's own handling;
 * that no other sink exists in code loaded at runtime; and nothing about the
 * rest of AG-BUG-070 (CDN pinning is F-0110; bind address, CSRF, eviction,
 * Dockerfile and accounting are separate items).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const e2e = join(repoRoot, 'examples', 'end2end-example');
const bjHtml = readFileSync(join(e2e, 'webapp-blackjack', 'static', 'index.html'), 'utf8');
const pbJs = readFileSync(join(e2e, 'webapp', 'static', 'app.js'), 'utf8');
const pbHtml = readFileSync(join(e2e, 'webapp', 'static', 'index.html'), 'utf8');

const PAYLOAD = '<img src=x onerror=alert(1)>';

describe('F-0242 Blackjack page', () => {
  it('renders no raw string through x-html: only the two escaping highlighters remain', () => {
    const sinks = [...bjHtml.matchAll(/\bx-html="([^"]*)"/g)].map(m => m[1]).sort();
    expect(sinks).toEqual(['syntaxHighlight(auditData)', 'syntaxHighlight(txData)']);
  });

  it('shows verification step detail as text', () => {
    expect(bjHtml).toMatch(/x-text="step\.detail"/);
  });

  function highlighter() {
    const start = bjHtml.indexOf('    decodeOpReturnHex(hex) {');
    const end = bjHtml.indexOf('    logIcon(type) {');
    expect(start).toBeGreaterThan(-1);
    expect(end).toBeGreaterThan(start);
    // The region is a run of object-literal methods separated by commas.
    return vm.runInNewContext('({' + bjHtml.slice(start, end) + '})', { TextDecoder }) as {
      syntaxHighlight(o: unknown): string;
    };
  }

  const hexOf = (s: string) => Buffer.from(s, 'utf8').toString('hex');

  it('syntaxHighlight escapes markup in audit fields', () => {
    const out = highlighter().syntaxHighlight({ dealer: PAYLOAD, [PAYLOAD]: 1 });
    expect(out).not.toContain('<img');
    expect(out).toContain('&lt;img');
  });

  it('syntaxHighlight escapes markup decoded from an OP_RETURN push', () => {
    const text = PAYLOAD;
    const json = JSON.stringify({ note: PAYLOAD });
    for (const data of [text, json]) {
      const push = Buffer.from(data, 'utf8');
      const hex = '6a' + push.length.toString(16).padStart(2, '0') + hexOf(data);
      const out = highlighter().syntaxHighlight({ scriptPubKey: hex });
      expect(out).toContain('op-return-tip');
      expect(out).not.toContain('<img');
      expect(out).toContain('&lt;img');
    }
  });
});

class StubEl {
  innerHTMLWrites: string[] = [];
  private text = '';
  get textContent() { return this.text + this.children.map(c => c.textContent).join(''); }
  set textContent(v: unknown) { this.text = String(v); this.children = []; }
  get innerHTML() { return this.innerHTMLWrites[this.innerHTMLWrites.length - 1] ?? ''; }
  set innerHTML(v: string) { this.innerHTMLWrites.push(String(v)); this.text = ''; this.children = []; }
  className = '';
  scrollTop = 0;
  scrollHeight = 0;
  children: StubEl[] = [];
  classes = new Set<string>();
  classList = {
    add: (...c: string[]) => c.forEach(x => this.classes.add(x)),
    remove: (...c: string[]) => c.forEach(x => this.classes.delete(x)),
    contains: (c: string) => this.classes.has(c),
  };
  get firstChild() { return this.children[0] ?? null; }
  appendChild(c: StubEl) { this.children.push(c); return c; }
  removeChild(c: StubEl) { this.children = this.children.filter(x => x !== c); return c; }
}

function pageWithApp() {
  const els = new Map<string, StubEl>();
  const all: StubEl[] = [];
  const mk = () => { const e = new StubEl(); all.push(e); return e; };
  const document = {
    getElementById: (id: string) => els.get(id) ?? (els.set(id, mk()), els.get(id)!),
    createElement: () => mk(),
    createTextNode: (t: string) => Object.assign(mk(), { textContent: t }),
  };
  const ctx = vm.createContext({
    document, console, alert: () => {}, setInterval: () => 0, clearInterval: () => {},
    setTimeout, clearTimeout, window: {},
    // A visitor with no session: restoreSession (if present) stays on init.
    fetch: async () => ({ ok: true, json: async () => ({ phase: 'init', inited: false }) }),
  });
  vm.runInContext(pbJs, ctx);
  return { ctx, els, all };
}

describe('F-0242 PriceBet page', () => {
  it('loads no x-html anywhere in its markup', () => {
    expect(pbHtml).not.toMatch(/\bx-html=/);
  });

  it('setLoading shows its message as text', () => {
    const { ctx, els, all } = pageWithApp();
    vm.runInContext(`setLoading(${JSON.stringify(PAYLOAD)})`, ctx);
    expect(els.get('status')!.textContent).toContain(PAYLOAD);
    for (const e of all) for (const w of e.innerHTMLWrites) expect(w).not.toContain('<img');
  });

  it('renderLog shows message, txid and type as text', () => {
    const { ctx, els, all } = pageWithApp();
    vm.runInContext(
      `state = { log: [{ type: ${JSON.stringify(PAYLOAD)}, message: ${JSON.stringify(PAYLOAD)}, txid: ${JSON.stringify(PAYLOAD)} }] }; renderLog();`,
      ctx,
    );
    for (const e of all) for (const w of e.innerHTMLWrites) expect(w).not.toContain('<img');
    expect(els.get('tx-log-entries')!.textContent).toContain(PAYLOAD);
    // The type goes into a class attribute value, never into markup.
    const entry = els.get('tx-log-entries')!.children[0];
    expect(entry.children.length).toBeGreaterThan(0);
  });

  it('showBetChoice shows the choice as text', () => {
    const { ctx, els, all } = pageWithApp();
    vm.runInContext(`showBetChoice('alice', ${JSON.stringify(PAYLOAD)})`, ctx);
    for (const e of all) for (const w of e.innerHTMLWrites) expect(w).not.toContain('<img');
    expect(els.get('alice-choice')!.textContent.toLowerCase()).toContain(PAYLOAD);
  });
});
