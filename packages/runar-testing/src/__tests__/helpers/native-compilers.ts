/**
 * F-0154 — fresh-clone gate for the test files that drive the Go / Rust / Zig /
 * Java compiler CLIs.
 *
 * Those files call each tier's built binary (`compilers/go/runar-go`,
 * `compilers/rust/target/release/runar-compiler-rust`,
 * `compilers/zig/zig-out/bin/runar-zig`, `compilers/java/build/libs/*.jar`).
 * On a fresh clone none of them exists, and `pnpm --filter runar-testing test`
 * failed on `missing compiler binary` instead of on anything it tests.
 *
 * `describeNative` / `itNative` take the tiers a block needs:
 *
 *   - every needed binary is built            -> the block runs unchanged;
 *   - one is missing, CI=true /
 *     GITHUB_ACTIONS=true (test-env.ts IS_CI)
 *     or RUNAR_REQUIRE_NATIVE_COMPILERS=1      -> the block runs unchanged, so
 *                                                 the file's own requireBin
 *                                                 FAILS naming the binary.
 *                                                 GitHub Actions never skips:
 *                                                 ts-compiler builds all four
 *                                                 before `pnpm run test`.
 *                                                 scripts/release.sh and
 *                                                 `pnpm run test:ci` set
 *                                                 RUNAR_REQUIRE_NATIVE_COMPILERS=1,
 *                                                 which turbo forwards;
 *   - one is missing otherwise (a dev clone)   -> the block is SKIPPED with one
 *                                                 visible placeholder case whose
 *                                                 name carries the missing binary
 *                                                 and its build command, and a
 *                                                 WARNING is printed to stderr once
 *                                                 per distinct reason.
 *
 * A skipped block's factory is NOT executed. Most of these files compile every
 * tier while collecting a describe, and vitest runs the factory of a
 * skipped describe block, so marking the block skipped alone would still throw.
 *
 * Tier names without a native binary (ts, python, ruby, ...) never gate.
 */
import { describe, it, test } from 'vitest';
import { existsSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

const REPO = join(__dirname, '..', '..', '..', '..', '..');

type NativeTier = 'go' | 'rust' | 'zig' | 'java';

/** Every native tier; for blocks that compare all seven compilers. */
export const ALL_NATIVE: readonly NativeTier[] = ['go', 'rust', 'zig', 'java'];

const NATIVE: Record<NativeTier, { path: string; build: string }> = {
  go: { path: 'compilers/go/runar-go', build: 'cd compilers/go && go build -o runar-go .' },
  rust: {
    path: 'compilers/rust/target/release/runar-compiler-rust',
    build: 'cd compilers/rust && cargo build --release',
  },
  zig: { path: 'compilers/zig/zig-out/bin/runar-zig', build: 'cd compilers/zig && zig build -Doptimize=ReleaseSafe' },
  java: { path: 'compilers/java/build/libs/*.jar', build: 'cd compilers/java && ./gradlew jar' },
};

export interface NativeProbe {
  exists(absPath: string): boolean;
  javaJar(): string | undefined;
}

const fsProbe: NativeProbe = {
  exists: (p) => existsSync(p),
  javaJar: () => {
    const libs = join(REPO, 'compilers', 'java', 'build', 'libs');
    return existsSync(libs) ? readdirSync(libs).find((f) => f.endsWith('.jar')) : undefined;
  },
};

export type NativeGate = { action: 'run' } | { action: 'skip'; reason: string };

/**
 * Same CI test as `src/test-env.ts` IS_CI; RUNAR_REQUIRE_NATIVE_COMPILERS=1, the
 * switch turbo forwards (turbo.json `passThroughEnv`) and that `scripts/release.sh`
 * and `pnpm run test:ci` set; and the cross-compiler suite's
 * RUNAR_REQUIRE_ALL_COMPILERS=1, which works only for a direct `vitest run`
 * because turbo's strict env mode drops it.
 */
function mustNotSkip(env: Record<string, string | undefined>): boolean {
  return (
    env.CI === 'true' ||
    env.GITHUB_ACTIONS === 'true' ||
    env.RUNAR_REQUIRE_NATIVE_COMPILERS === '1' ||
    env.RUNAR_REQUIRE_ALL_COMPILERS === '1'
  );
}

function isNative(t: string): t is NativeTier {
  return Object.prototype.hasOwnProperty.call(NATIVE, t);
}

export function nativeGate(
  needs: readonly string[],
  env: Record<string, string | undefined> = process.env,
  probe: NativeProbe = fsProbe,
): NativeGate {
  const missing = [...new Set(needs)].filter(isNative).filter((t) =>
    t === 'java' ? probe.javaJar() === undefined : !probe.exists(join(REPO, NATIVE[t].path)),
  );
  if (missing.length === 0 || mustNotSkip(env)) return { action: 'run' };
  const list = missing.map((t) => `${t}: ${NATIVE[t].path} (build: ${NATIVE[t].build})`).join('; ');
  return {
    action: 'skip',
    reason:
      `native compiler not built — ${list}. ` +
      'Set RUNAR_REQUIRE_NATIVE_COMPILERS=1 (or CI=true) to fail instead of skip.',
  };
}

const warned = new Set<string>();

/** Registers the visible skipped placeholder; injectable so the gate's own test does not add a real skip. */
export type SkipRegistrar = (name: string, reason: string) => void;

/**
 * One visible skipped case standing in for a gated block or case. Its title
 * names the block and carries the missing binary and its build command. The
 * WARNING goes to process.stderr, not console: vitest hides console output of
 * passing files by default, so a console.warn here was never seen.
 */
const registerSkip: SkipRegistrar = (name, reason) => {
  if (!warned.has(reason)) {
    warned.add(reason);
    process.stderr.write(`WARNING: ${reason}\n`);
  }
  test.skip(`F-0154 native compiler not built: ${name} — ${reason}`, () => {});
};

/** Register `factory` as a describe block, or as a skipped placeholder WITHOUT running it. */
export function describeGated(
  gate: NativeGate,
  name: string,
  factory: () => void,
  register: SkipRegistrar = registerSkip,
): void {
  if (gate.action === 'run') describe(name, factory);
  else register(name, gate.reason);
}

export function describeNative(needs: readonly string[], name: string, factory: () => void): void {
  describeGated(nativeGate(needs), name, factory);
}

export function itNative(
  needs: readonly string[],
  name: string,
  fn: () => unknown,
  timeout?: number,
): void {
  const gate = nativeGate(needs);
  if (gate.action === 'run') it(name, fn, timeout);
  else registerSkip(name, gate.reason);
}
