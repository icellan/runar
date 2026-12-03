import { describe, it, expect } from 'vitest';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

/**
 * F-0114 (CL-BUG-247, AG-BUG-058 part 1): the published Rust crates must not
 * exact-pin a (non-dev) dependency.
 *
 * compilers/rust/Cargo.toml declared `serde = { version = "=1.0.203" }`.
 * runar-lang (packages/runar-rs) path-depends on runar-compiler-rust, so the
 * `=` requirement reached every downstream consumer: a project that also asks
 * for serde_json >= 1.0.149 (which needs serde >= 1.0.220, the serde_core
 * split) could not resolve at all -- `cargo generate-lockfile` failed with
 * "failed to select a version for `serde`".
 *
 * A library's manifest states what it is COMPATIBLE with; reproducibility of
 * the repo's own builds is the job of the checked-in Cargo.lock files (and
 * `--locked`), not of `=` requirements that every consumer inherits.
 *
 * What this proves:
 *   1. No [dependencies] / [build-dependencies] / [target.*.dependencies]
 *      entry in the three published crate manifests uses an exact `=`
 *      comparator (dev-dependencies are not inherited by consumers and are not
 *      checked).
 *   2. A fresh crate depending on runar-lang (by path) plus
 *      `serde_json = "1.0.149"` resolves with `cargo generate-lockfile`.
 *      This step needs the crates.io index (network) and fails hard if cargo
 *      is unavailable, like tests/rust-cargo-manifest.test.ts.
 *
 *   3. The serde that resolution picks actually COMPILES swc_common, the
 *      dependency that cannot build against serde >= 1.0.225 (swc_common
 *      0.37.5 does `pub use serde::__private`, which serde 1.0.225 removed).
 *      A plain caret `"1.0.203"` passes (1) and (2) but resolves serde 1.0.229
 *      and fails here with E0432, so (3) is what keeps the bound honest.
 *
 * What this does NOT prove:
 *   - That runar-lang works with serde >= 1.0.225. It does not: the bound in
 *     compilers/rust/Cargo.toml excludes it until swc is upgraded, so a
 *     downstream crate that needs serde >= 1.0.225 still fails to resolve.
 *   - That the whole runar-lang graph compiles in the probe; only the
 *     swc_common subgraph is checked, to keep the test short.
 *   - Anything about the other AG-BUG-058 parts (standalone `go get` of
 *     packages/runar-go, the go.work toolchain pin, root engines.node,
 *     check-ts-advisories.mjs fail-open). Those are separate defects.
 */

const REPO = resolve(__dirname, '..');

const PUBLISHED_CRATES = [
  'compilers/rust/Cargo.toml',
  'packages/runar-rs/Cargo.toml',
  'packages/runar-rs-macros/Cargo.toml',
];

// Section headers whose entries are inherited by downstream consumers.
function isInheritedDepSection(header: string): boolean {
  return (
    header === 'dependencies' ||
    header === 'build-dependencies' ||
    /^target\..+\.(dependencies|build-dependencies)$/.test(header)
  );
}

// Returns every `name -> requirement` whose requirement contains an exact
// `=` comparator (e.g. "=1.0.203", ">=1, =1.2"). `>=` / `<=` are not exact.
function exactPins(manifest: string): string[] {
  const hits: string[] = [];
  let section = '';
  for (const raw of manifest.split('\n')) {
    const line = raw.replace(/#.*$/, '').trim();
    if (line === '') continue;
    const h = line.match(/^\[([^\]]+)\]$/);
    if (h) {
      section = h[1]!.trim();
      continue;
    }
    if (!isInheritedDepSection(section)) continue;
    const m = line.match(/^([A-Za-z0-9_-]+)\s*=\s*(.+)$/);
    if (!m) continue;
    const name = m[1]!;
    const rhs = m[2]!;
    let req: string | undefined;
    const bare = rhs.match(/^"([^"]*)"/);
    if (bare) req = bare[1];
    else req = rhs.match(/\bversion\s*=\s*"([^"]*)"/)?.[1];
    if (req === undefined) continue;
    const exact = req
      .split(',')
      .map((c) => c.trim())
      .some((c) => c.startsWith('='));
    if (exact) hits.push(`${name} = "${req}"`);
  }
  return hits;
}

describe('F-0114: published Rust crates carry no exact dependency pins', () => {
  for (const rel of PUBLISHED_CRATES) {
    it(`${rel} has no exact '=' requirement in an inherited dependency table`, () => {
      const pins = exactPins(readFileSync(join(REPO, rel), 'utf-8'));
      expect(pins, `${rel} exact-pins: ${pins.join('; ')}`).toEqual([]);
    });
  }

  it('a fresh crate depending on runar-lang + serde_json 1.0.149 resolves and builds swc_common', () => {
    const dir = mkdtempSync(join(tmpdir(), 'f0114-probe-'));
    try {
      mkdirSync(join(dir, 'src'));
      writeFileSync(join(dir, 'src', 'main.rs'), 'fn main() {}\n');
      const runarLang = join(REPO, 'packages/runar-rs').replace(/\\/g, '/');
      writeFileSync(
        join(dir, 'Cargo.toml'),
        [
          '[package]',
          'name = "f0114-probe"',
          'version = "0.0.0"',
          'edition = "2021"',
          'publish = false',
          '',
          '[workspace]',
          '',
          '[dependencies]',
          `runar-lang = { path = "${runarLang}" }`,
          'serde_json = "1.0.149"',
          '',
        ].join('\n'),
      );
      let out = '';
      let ok = true;
      try {
        execFileSync('cargo', ['generate-lockfile'], {
          cwd: dir,
          encoding: 'utf-8',
          stdio: ['ignore', 'pipe', 'pipe'],
        });
      } catch (e: any) {
        ok = false;
        out = `${e.stdout ?? ''}${e.stderr ?? ''}${e.code === 'ENOENT' ? ' (cargo not found)' : ''}`;
      }
      expect(ok, `cargo generate-lockfile failed:\n${out}`).toBe(true);

      try {
        execFileSync('cargo', ['check', '-p', 'swc_common'], {
          cwd: dir,
          encoding: 'utf-8',
          stdio: ['ignore', 'pipe', 'pipe'],
        });
      } catch (e: any) {
        ok = false;
        out = `${e.stdout ?? ''}${e.stderr ?? ''}`;
      }
      expect(ok, `cargo check -p swc_common failed on the resolved serde:\n${out}`).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }, 300_000);
});
