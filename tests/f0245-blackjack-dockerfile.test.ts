/**
 * F-0245 (AG-BUG-070 part 4): examples/end2end-example/webapp-blackjack/Dockerfile
 * built the binary with CGO_ENABLED=1 (the Go compiler frontend links
 * go-tree-sitter, which does not build with CGO_ENABLED=0) and then copied it
 * into `FROM scratch` with no ENTRYPOINT. A cgo binary is dynamically linked
 * against libc, so in an image with no libc and no loader the kernel answers
 * `exec /script21: no such file or directory`; and with no ENTRYPOINT or CMD
 * the container has nothing to start anyway.
 *
 * The runtime stage is now a libc-bearing base (distroless cc) and starts the
 * binary through ENTRYPOINT. The contract source and the static assets are
 * embedded in the binary (F-0224, F-0110), so nothing else is copied.
 *
 * This file stays a text check on the Dockerfile because the Go module that
 * holds it is not run by CI and `docker build` needs a registry and a daemon.
 * What this proves: the last stage is not scratch while the binary is built
 * with cgo, it has an ENTRYPOINT, and that ENTRYPOINT runs the very path the
 * binary is copied to.
 * What it does not prove: that the image builds or the server answers; that is
 * checked by hand (see the F-0245 report) and not by CI. It says nothing about
 * the XSS, bind-address, CSRF, session-eviction or accounting parts of
 * AG-BUG-070.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const dockerfile = readFileSync(
  join(repoRoot, 'examples', 'end2end-example', 'webapp-blackjack', 'Dockerfile'),
  'utf8',
);

// Split into stages at each FROM, joining backslash continuations.
const lines = dockerfile.replace(/\\\n/g, ' ').split('\n').map(l => l.trim()).filter(l => l && !l.startsWith('#'));
const stages: string[][] = [];
for (const l of lines) {
  if (/^FROM\s/i.test(l)) stages.push([l]);
  else stages[stages.length - 1]?.push(l);
}
const builder = stages[0];
const last = stages[stages.length - 1];
const base = last[0].split(/\s+/)[1];

describe('F-0245 webapp-blackjack Dockerfile', () => {
  it('has a builder stage and a distinct runtime stage', () => {
    expect(stages.length).toBeGreaterThanOrEqual(2);
  });

  it('does not run a cgo binary in an image without libc', () => {
    const cgoOn = builder.some(l => /CGO_ENABLED=1/.test(l));
    const cgoOff = builder.some(l => /CGO_ENABLED=0/.test(l));
    expect(cgoOn || cgoOff).toBe(true);
    if (base.toLowerCase() === 'scratch') {
      expect(cgoOff).toBe(true);
    }
  });

  it('starts the copied binary through ENTRYPOINT', () => {
    const copy = last.find(l => /^COPY\s+--from=/i.test(l));
    expect(copy).toBeDefined();
    const dest = copy!.split(/\s+/).pop()!;
    const entry = last.find(l => /^ENTRYPOINT\s/i.test(l));
    expect(entry).toBeDefined();
    expect(entry).toContain(dest);
  });
});
