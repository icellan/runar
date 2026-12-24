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
 *   3. The serde that resolution picks actually COMPILES swc_common. Under
 *      swc_common 0.37 this was the binding check (it did `pub use
 *      serde::__private`, which serde 1.0.225 removed, so the manifest
 *      carried a `<1.0.225` bound). Since the swc upgrade (#248: swc_common
 *      28, serde = "1.0") there is no upper bound; (3) keeps that honest.
 *   4. The ONE exact pin allowed: `swc_ecma_parser = "=48.1.1"` in
 *      compilers/rust/Cargo.toml, and only while its `features` list
 *      contains "unstable". That feature exposes the lexer token types the
 *      F-213 nesting guard (src/frontend/ts_nesting.rs) and the parser.rs
 *      pre-scans use; swc keeps them outside its semver promise, so exactly
 *      48.1.1 is the honest compatibility statement (user decision,
 *      2026-12-10). Porting off the `unstable` types is a tracked follow-up.
 *      Any other exact pin, another version string, another manifest, or the
 *      same pin without `unstable` still fails (the narrowness cases below).
 *
 * What this does NOT prove:
 *   - That a downstream crate needing another swc_ecma_parser 48.x resolves
 *     alongside runar-lang. It does not: the exact pin forbids it.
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

// The one exact pin allowed (see point 4 above): this manifest, this crate,
// this exact requirement, and only with the `unstable` feature enabled.
function isAllowedExactPin(rel: string, name: string, req: string, rhs: string): boolean {
  if (rel !== 'compilers/rust/Cargo.toml' || name !== 'swc_ecma_parser' || req !== '=48.1.1') {
    return false;
  }
  const feats = rhs.match(/\bfeatures\s*=\s*\[([^\]]*)\]/)?.[1] ?? '';
  return [...feats.matchAll(/"([^"]*)"/g)].some((f) => f[1] === 'unstable');
}

// Returns every `name -> requirement` whose requirement contains an exact
// `=` comparator (e.g. "=1.0.203", ">=1, =1.2"). `>=` / `<=` are not exact.
function exactPins(manifest: string, rel: string): string[] {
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
    if (exact && !isAllowedExactPin(rel, name, req, rhs)) hits.push(`${name} = "${req}"`);
  }
  return hits;
}

describe('F-0114: published Rust crates carry no exact dependency pins', () => {
  for (const rel of PUBLISHED_CRATES) {
    it(`${rel} has no exact '=' requirement in an inherited dependency table`, () => {
      const pins = exactPins(readFileSync(join(REPO, rel), 'utf-8'), rel);
      expect(pins, `${rel} exact-pins: ${pins.join('; ')}`).toEqual([]);
    });
  }

  describe('the swc_ecma_parser exception is narrow', () => {
    const RUST = 'compilers/rust/Cargo.toml';
    const ALLOWED = 'swc_ecma_parser = { version = "=48.1.1", features = ["unstable"] }';
    const m = (...deps: string[]) => ['[dependencies]', ...deps, ''].join('\n');

    it('the allowed form passes', () => {
      expect(exactPins(m(ALLOWED), RUST)).toEqual([]);
    });
    it('a second exact pin beside it still fails', () => {
      expect(exactPins(m(ALLOWED, 'serde = "=1.0.203"'), RUST)).toEqual(['serde = "=1.0.203"']);
    });
    it('a different version string fails', () => {
      const dep = 'swc_ecma_parser = { version = "=48.1.2", features = ["unstable"] }';
      expect(exactPins(m(dep), RUST)).toEqual(['swc_ecma_parser = "=48.1.2"']);
    });
    it('the same pin without `unstable` fails', () => {
      expect(exactPins(m('swc_ecma_parser = { version = "=48.1.1" }'), RUST)).toEqual([
        'swc_ecma_parser = "=48.1.1"',
      ]);
      expect(exactPins(m('swc_ecma_parser = "=48.1.1"'), RUST)).toEqual(['swc_ecma_parser = "=48.1.1"']);
      const other = 'swc_ecma_parser = { version = "=48.1.1", features = ["unstable-x"] }';
      expect(exactPins(m(other), RUST)).toEqual(['swc_ecma_parser = "=48.1.1"']);
    });
    it('the same pin in another published manifest fails', () => {
      expect(exactPins(m(ALLOWED), 'packages/runar-rs/Cargo.toml')).toEqual(['swc_ecma_parser = "=48.1.1"']);
    });
  });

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
