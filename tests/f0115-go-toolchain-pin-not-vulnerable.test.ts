/**
 * F-0115 (CL-BUG-248, AG-BUG-058 part 3): go.work pinned `toolchain go1.26.6`.
 *
 * With the default GOTOOLCHAIN=auto, a developer whose local Go is older than
 * the pin auto-downloads EXACTLY the pinned release, so the pin decides which
 * standard library the workspace is built and tested with. go1.26.6 is
 * affected by GO-2026-6603/6611/6612/6613/6617 (net/http, fixed in 1.26.9),
 * GO-2026-6809 (crypto/x509, fixed in 1.26.10) and GO-2026-6859 (net/http,
 * fixed in 1.26.11) -- the advisory chain recorded in
 * .github/workflows/dependency-audit.yml, whose govulncheck job pins
 * `go-version` to the first patched point release.
 *
 * The audit job's `go-version` is the one place the repo declares the minimum
 * patched Go release. This test holds go.work's toolchain pin to be >= it, so
 * the next audit bump that is not mirrored into go.work fails here.
 *
 * What this proves:
 *   - go.work declares a `toolchain goX.Y.Z` line on the SAME major.minor line
 *     as the dependency-audit govulncheck job's pin, and not older than it.
 *     A higher minor (go1.27.0) is rejected: it sorts above go1.26.11 but is
 *     affected by the same advisories, since each line has its own fixes.
 *
 * What this does NOT prove:
 *   - That the audit job's pin is itself free of advisories; that is what the
 *     govulncheck job checks at CI time against the live vuln DB.
 *   - Anything about the floating `go-version: '1.26'` setup-go entries in
 *     other workflows (they resolve to the newest 1.26.x, and the go.work pin
 *     makes GOTOOLCHAIN=auto switch up to it when the runner's is older).
 *     ASSUMPTION: actions/setup-go@v5 leaves GOTOOLCHAIN unset (neither its
 *     src/main.ts nor dist/setup/index.js at the v5 tag sets it), so Go's
 *     default `auto` applies. A setup-go release that exports
 *     GOTOOLCHAIN=local would silently drop that switch-up; nothing here
 *     detects it.
 *   - Anything when a developer sets GOTOOLCHAIN=local with an older 1.26.x:
 *     Go then ignores the toolchain line by design.
 *   - The other AG-BUG-058 parts (standalone `go get` of packages/runar-go,
 *     root engines.node, check-ts-advisories.mjs fail-open). Separate defects.
 */

import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

const REPO = resolve(__dirname, '..');

type Ver = [number, number, number];

function parseVer(s: string): Ver {
  const m = s.match(/^(\d+)\.(\d+)(?:\.(\d+))?$/);
  if (!m) throw new Error(`not a Go release version: ${JSON.stringify(s)}`);
  return [Number(m[1]), Number(m[2]), Number(m[3] ?? 0)];
}

function cmp(a: Ver, b: Ver): number {
  for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i]! - b[i]!;
  return 0;
}

/**
 * Why `toolchain` (go.work) may not satisfy the audited pin `audit`, or null
 * when it does.
 */
function pinProblem(toolchain: string, audit: string): string | null {
  const tc = parseVer(toolchain);
  const au = parseVer(audit);
  // Patch numbers only order releases within one major.minor line: a higher
  // minor (e.g. go1.27.0 vs go1.26.11) is NOT evidence of the fixes, because
  // each line gets its own backport. Require the same line first.
  if (tc[0] !== au[0] || tc[1] !== au[1]) {
    return (
      `go.work pins toolchain go${toolchain} but the dependency-audit go-audit job ` +
      `pins go${audit}, a different major.minor line; patch numbers do not compare ` +
      'across lines. Move the audit go-version to the same minor line first (to ' +
      "that line's first release free of the advisories it lists), then pin go.work " +
      'to it or later'
    );
  }
  if (cmp(tc, au) < 0) {
    return (
      `go.work pins toolchain go${toolchain}, older than the patched go${audit} the ` +
      'dependency-audit govulncheck job requires; GOTOOLCHAIN=auto would ' +
      'download the vulnerable release'
    );
  }
  return null;
}

function goWorkToolchain(): string | null {
  const text = readFileSync(join(REPO, 'go.work'), 'utf8');
  const m = text.match(/^toolchain\s+go(\S+)\s*$/m);
  return m ? m[1]! : null;
}

/** The `go-version:` of the go-audit (govulncheck) job in dependency-audit.yml. */
function auditGoVersion(): string {
  const text = readFileSync(join(REPO, '.github/workflows/dependency-audit.yml'), 'utf8');
  const start = text.search(/^ {2}go-audit:\s*$/m);
  expect(start, 'dependency-audit.yml: go-audit job not found').toBeGreaterThanOrEqual(0);
  const rest = text.slice(start + 1);
  const nextJob = rest.search(/^ {2}[A-Za-z0-9_-]+:\s*$/m);
  const job = nextJob >= 0 ? rest.slice(0, nextJob) : rest;
  const m = job.match(/^\s*go-version:\s*['"]?([0-9.]+)['"]?\s*$/m);
  expect(m, 'dependency-audit.yml: go-audit job has no go-version').not.toBeNull();
  return m![1]!;
}

describe('F-0115: go.work toolchain pin is not older than the audited patched Go', () => {
  it('parses both versions as full point releases', () => {
    const audit = auditGoVersion();
    expect(audit, 'audit go-version must name a patch release').toMatch(/^\d+\.\d+\.\d+$/);
    const tc = goWorkToolchain();
    expect(tc, 'go.work has no `toolchain goX.Y.Z` line').not.toBeNull();
    expect(tc!).toMatch(/^\d+\.\d+\.\d+$/);
  });

  it('go.work toolchain is on the go-audit go-version minor line and >= it', () => {
    const audit = auditGoVersion();
    const tc = goWorkToolchain()!;
    expect(pinProblem(tc, audit)).toBeNull();
  });

  // The comparator itself, against the audit pin 1.26.11. go1.27.0 is the
  // case that matters: it sorts above 1.26.11 but is affected by the same
  // advisories (the 1.27 line is fixed only in 1.27.2 / 1.27.3 / 1.27.4), so a
  // plain ">=" across minor lines would wave it through.
  it.each([
    ['1.26.11', true],
    ['1.26.12', true],
    ['1.26.6', false],
    ['1.25.9', false],
    ['1.27.0', false],
  ])('pin go%s against audit go1.26.11 -> accepted=%s', (toolchain, accepted) => {
    expect(pinProblem(toolchain, '1.26.11') === null).toBe(accepted);
  });
});
