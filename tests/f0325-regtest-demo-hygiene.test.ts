/**
 * F-0325 — regtest demo hygiene.
 *
 * 1. The Ruby regtest demo ran the compiler as `ruby ... 2>&1` and handed the
 *    MERGED stdout+stderr to `RunarArtifact.from_json`. Any RubyGems/bundler
 *    warning on stderr (the demo is documented to run under `bundle exec`)
 *    then made the artifact JSON unparseable, while the spec helper already
 *    captured the two streams separately for exactly that reason.
 * 2. The TS regtest demo printed Alice's and Bob's raw private keys; the
 *    settle demo had already dropped those lines.
 *
 * Proves: no `2>&1` merge in any end2end-example source, the Ruby demo goes
 * through the shared stdout-only compiler wrapper, and no end2end-example TS
 * demo labels a private key for display. Does not prove: the wrapper's runtime
 * behaviour (that is the `compiler runner` block in
 * examples/end2end-example/ruby/price_bet_spec.rb, run by `pnpm run e2e:ruby`).
 */

import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, dirname, resolve, extname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const E2E = join(ROOT, 'examples/end2end-example');

function walk(dir: string, exts: string[], out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name === 'target' || name === '.git') continue;
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p, exts, out);
    else if (exts.includes(extname(p))) out.push(p);
  }
  return out;
}

describe('F-0325: regtest demo hygiene', () => {
  it('no end2end-example script or demo merges stderr into stdout with 2>&1', () => {
    const offenders = walk(E2E, ['.rb', '.ts', '.py', '.sh', '.go', '.rs', '.zig', '.java'])
      .filter((f) => readFileSync(f, 'utf8').includes('2>&1'))
      .map((f) => f.slice(ROOT.length + 1));
    expect(offenders).toEqual([]);
  });

  it('the Ruby regtest demo compiles through the shared stdout-only wrapper', () => {
    const src = readFileSync(join(E2E, 'ruby/regtest_demo.rb'), 'utf8');
    expect(src).not.toContain('2>&1');
    expect(src).toContain("require_relative 'compiler_runner'");
    expect(src).toContain('run_ruby_compiler(');
  });

  it('no end2end-example TS demo prints a private key', () => {
    const offenders = walk(join(E2E, 'ts'), ['.ts'])
      .filter((f) => readFileSync(f, 'utf8').includes("label('Private key'"))
      .map((f) => f.slice(ROOT.length + 1));
    expect(offenders).toEqual([]);
  });
});
