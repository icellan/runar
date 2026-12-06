/**
 * F-0154 — `pnpm --filter runar-testing test` on a fresh clone.
 *
 * Twenty-eight files in this package drive the Go / Rust / Zig / Java compiler
 * CLIs. On a fresh clone (`pnpm install && pnpm -r build`, no native builds)
 * every one of them threw `missing compiler binary .../compilers/go/runar-go`
 * and the package suite failed: 28 files, 625 tests, none of them about the
 * code under test.
 *
 * The gate in `helpers/native-compilers.ts` decides, per block, whether the
 * native compilers it needs are built:
 *
 *   - all present                      -> run
 *   - one missing, not CI              -> SKIP, visibly, naming the binary and
 *                                         the build command
 *   - one missing, CI=true /
 *     GITHUB_ACTIONS=true /
 *     RUNAR_REQUIRE_NATIVE_COMPILERS=1 /
 *     RUNAR_REQUIRE_ALL_COMPILERS=1    -> run, so the file's own requireBin
 *                                         FAILS naming the missing binary
 *
 * RUNAR_REQUIRE_NATIVE_COMPILERS is the switch that works through turbo
 * (turbo.json passThroughEnv); scripts/release.sh and `pnpm run test:ci` set it.
 * RUNAR_REQUIRE_ALL_COMPILERS is honoured for a direct `vitest run` only: turbo's
 * strict env mode drops it.
 *
 * Proves: the decision table above, with env and filesystem injected; that a
 * skipped block's factory is never executed (most of these files compile every
 * tier while COLLECTING a describe, and vitest runs a skipped describe's factory,
 * so a gate that only marked the block skipped would still throw); that turbo
 * forwards the require flag and `test:ci` sets it; and that every test file here
 * that references a native compiler output imports the gate.
 * Does NOT prove: that CI builds the binaries (ci.yml's ts-compiler job does,
 * before `pnpm run test`; CI=true holds the gate shut there); that every native
 * call site in those files goes through describeNative/itNative (an ungated
 * site fails loudly on a fresh clone rather than passing); or that the gated
 * files pass — they run unchanged whenever the binaries exist. The release.sh
 * half is pinned in tests/release-script.test.ts.
 */
import { describe, it, expect } from 'vitest';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { nativeGate, describeGated, type NativeProbe } from './helpers/native-compilers.js';

const ALL_PRESENT: NativeProbe = { exists: () => true, javaJar: () => '/x/runar-java.jar' };
const NOTHING_BUILT: NativeProbe = { exists: () => false, javaJar: () => undefined };
const ONLY_GO_MISSING: NativeProbe = {
  exists: (p) => !p.endsWith('/runar-go'),
  javaJar: () => '/x/runar-java.jar',
};

describe('F-0154 native compiler gate — decision table', () => {
  it('all native compilers built -> run', () => {
    expect(nativeGate(['go', 'rust', 'zig', 'java'], {}, ALL_PRESENT)).toEqual({ action: 'run' });
  });

  it('a missing binary outside CI -> skip, naming the binary and its build command', () => {
    const g = nativeGate(['go', 'rust'], {}, ONLY_GO_MISSING);
    expect(g.action).toBe('skip');
    if (g.action !== 'skip') return;
    expect(g.reason).toContain('compilers/go/runar-go');
    expect(g.reason).toContain('cd compilers/go && go build -o runar-go .');
    expect(g.reason).not.toContain('rust');
  });

  it('nothing built outside CI -> skip, naming every missing tier', () => {
    const g = nativeGate(['go', 'rust', 'zig', 'java'], {}, NOTHING_BUILT);
    expect(g.action).toBe('skip');
    if (g.action !== 'skip') return;
    for (const needle of [
      'compilers/go/runar-go',
      'compilers/rust/target/release/runar-compiler-rust',
      'compilers/zig/zig-out/bin/runar-zig',
      'compilers/java/build/libs',
      'cargo build --release',
      'zig build',
      './gradlew jar',
    ]) {
      expect(g.reason).toContain(needle);
    }
  });

  it('CI=true with a missing binary -> run (the test then FAILS naming the binary; CI never skips)', () => {
    expect(nativeGate(['go'], { CI: 'true' }, NOTHING_BUILT)).toEqual({ action: 'run' });
  });

  it('GITHUB_ACTIONS=true with a missing binary -> run', () => {
    expect(nativeGate(['java'], { GITHUB_ACTIONS: 'true' }, NOTHING_BUILT)).toEqual({ action: 'run' });
  });

  it('RUNAR_REQUIRE_ALL_COMPILERS=1 with a missing binary -> run', () => {
    expect(nativeGate(['zig'], { RUNAR_REQUIRE_ALL_COMPILERS: '1' }, NOTHING_BUILT)).toEqual({ action: 'run' });
  });

  it('RUNAR_REQUIRE_NATIVE_COMPILERS=1 (the flag turbo forwards; release.sh and test:ci set it) -> run', () => {
    expect(nativeGate(['go'], { RUNAR_REQUIRE_NATIVE_COMPILERS: '1' }, NOTHING_BUILT)).toEqual({ action: 'run' });
  });

  it('the skip reason names the switch that works through turbo', () => {
    const g = nativeGate(['go'], {}, NOTHING_BUILT);
    expect(g.action === 'skip' && g.reason).toContain('RUNAR_REQUIRE_NATIVE_COMPILERS=1');
  });

  it('CI=false is not CI -> skip', () => {
    expect(nativeGate(['go'], { CI: 'false' }, NOTHING_BUILT).action).toBe('skip');
  });

  it('tiers with no native binary (ts / python / ruby) never gate a block', () => {
    expect(nativeGate(['ts', 'python', 'ruby'], {}, NOTHING_BUILT)).toEqual({ action: 'run' });
  });
});

// The registrar is injected so this probe records the placeholder instead of
// adding a real skipped case to every run (CI included).
let skippedFactoryRan = false;
const placeholders: string[] = [];
describeGated(
  { action: 'skip', reason: 'F-0154 probe: factory must not run' },
  'F-0154 probe block',
  () => {
    skippedFactoryRan = true;
    throw new Error('a skipped native block must not be collected');
  },
  (name, reason) => placeholders.push(`${name} | ${reason}`),
);

describe('F-0154 native compiler gate — a skipped block is never collected', () => {
  it('the skipped factory did not run (collection-time compiles cannot throw)', () => {
    expect(skippedFactoryRan).toBe(false);
  });

  it('a skipped block is replaced by exactly one placeholder carrying the reason', () => {
    expect(placeholders).toEqual(['F-0154 probe block | F-0154 probe: factory must not run']);
  });
});

describe('F-0154 the non-CI gates hold the native gate shut', () => {
  const root = join(__dirname, '..', '..', '..', '..');

  it('turbo forwards RUNAR_REQUIRE_NATIVE_COMPILERS to every package test run', () => {
    // turbo 2 runs tasks in strict env mode: an undeclared variable never
    // reaches vitest (measured for F-0154: RUNAR_REQUIRE_ALL_COMPILERS is dropped).
    const turbo = JSON.parse(readFileSync(join(root, 'turbo.json'), 'utf8'));
    expect(turbo.tasks.test.passThroughEnv).toContain('RUNAR_REQUIRE_NATIVE_COMPILERS');
  });

  it('pnpm run test:ci runs test:all with RUNAR_REQUIRE_NATIVE_COMPILERS=1 (it mirrors CI, which never skips)', () => {
    const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
    expect(pkg.scripts['test:ci']).toMatch(/(^|&& )RUNAR_REQUIRE_NATIVE_COMPILERS=1 pnpm run test:all( &&|$)/);
  });
});

describe('F-0154 every native-compiler test file routes through the gate', () => {
  it('each file referencing a Go / Rust / Zig / Java build output imports helpers/native-compilers', () => {
    const dir = __dirname;
    const native = /'runar-go'|runar-compiler-rust|'runar-zig'|'build', 'libs'/;
    const files = readdirSync(dir).filter((f) => f.endsWith('.test.ts'));
    const offenders: string[] = [];
    let gated = 0;
    for (const f of files) {
      const src = readFileSync(join(dir, f), 'utf8');
      if (!native.test(src)) continue;
      if (/from '\.\/helpers\/native-compilers\.js'/.test(src)) gated++;
      else offenders.push(f);
    }
    expect(offenders, 'these drive a native compiler CLI without the fresh-clone gate').toEqual([]);
    // Floor: the 28 files of F-0154. A regex that stopped matching would pass vacuously.
    expect(gated).toBeGreaterThanOrEqual(28);
  });
});
