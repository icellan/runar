import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runInNewContext } from 'node:vm';

// F-0345: the playground loads the PriceBet template but sent
// `P2PKH.runar.<ext>` with it, so the banner and every diagnostic named a file
// that does not exist. The server derives the name from `lang`.
const app = readFileSync(join(dirname(fileURLToPath(import.meta.url)), 'static/app.js'), 'utf8');

describe('playground compile request', () => {
  it('does not name a file other than the loaded template', async () => {
    const bodies: Array<{ lang: string; filename?: string }> = [];
    const element = (): Record<string, unknown> => ({
      value: '',
      firstChild: null,
      classList: { add() {}, remove() {}, contains: () => false },
      appendChild() {},
      addEventListener() {},
    });
    const elements: Record<string, Record<string, unknown>> = {
      'pg-lang-select': { ...element(), value: 'ts' },
    };
    const context = {
      document: {
        getElementById: (id: string) => (elements[id] ??= element()),
        createElement: element,
        createTextNode: element,
        querySelectorAll: () => [],
        addEventListener() {},
      },
      fetch: async (path: string, opts: { body?: string }) => {
        if (path === '/api/compile') bodies.push(JSON.parse(opts.body!));
        return { ok: false, json: async () => ({ error: 'stub' }) };
      },
      console,
    };
    runInNewContext(app, context);
    await runInNewContext('compileSource()', context);

    expect(bodies).toHaveLength(1);
    expect(bodies[0]!.lang).toBe('ts');
    expect(bodies[0]!.filename ?? 'PriceBet.runar.ts').toBe('PriceBet.runar.ts');
  });
});
