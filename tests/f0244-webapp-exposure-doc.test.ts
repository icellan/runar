/**
 * F-0244 (AG-BUG-070): both demo webapps listen on every interface and accept
 * state-changing POSTs from anyone who can reach the port, and nothing said so.
 *
 * Proves: both servers still bind ":"+port, and examples/README.md says what
 * that exposes. If a server changes its bind address, this test fails so the
 * text is updated.
 * Does not fix the exposure: binding loopback would break the Docker path, which
 * is left open for a decision.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const read = (p: string) => readFileSync(resolve(__dirname, '..', p), 'utf8');

describe('F-0244: the demo webapps say who can reach them', () => {
  it.each(['webapp', 'webapp-blackjack'])('%s still listens on all interfaces', (app) => {
    expect(read(`examples/end2end-example/${app}/main.go`)).toMatch(/Addr:\s+":" \+ port/);
  });

  it('examples/README.md states the exposure', () => {
    const doc = read('examples/README.md');
    expect(doc).toMatch(/listen on all network interfaces/);
    expect(doc).toMatch(/no authentication and no CSRF protection/);
    expect(doc).toMatch(/\/api\/tx/);
  });
});
