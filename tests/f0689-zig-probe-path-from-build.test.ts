/**
 * F-0689: examples/zig rejection tests launched the assert probe through the
 * fixed relative path "zig-out/bin/assert_probe". The build installed the
 * probe and ordered the test run after the install step, but nothing told the
 * tests where the install went. With `--prefix`/`-p` (a nondefault install
 * location) the probe is not at zig-out/bin, so the suite either failed to
 * launch it or silently ran a stale probe left at the default path by an
 * earlier build.
 *
 * What this proves (textual): build.zig hands the test module the path of the
 * probe THIS build produced (an options module fed by the probe's emitted
 * binary), and examples_test.zig launches the probe only through that path,
 * with no "zig-out" literal left.
 *
 * What this does NOT prove: that the Zig build runs. The host Zig (0.17) cannot
 * build this repo and CI pins 0.16.0; the Zig check is `zig ast-check` plus
 * CI's `zig build test` in examples/zig. A real nondefault-prefix run
 * (`zig build test --prefix /tmp/x`, no zig-out/bin/assert_probe) is the
 * end-to-end proof and is CI/manual only.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

const DIR = resolve(__dirname, '..', 'examples', 'zig');
const build = readFileSync(join(DIR, 'build.zig'), 'utf-8');
const tests = readFileSync(join(DIR, 'examples_test.zig'), 'utf-8');

describe('F-0689 examples/zig assert probe path comes from the build', () => {
  it('examples_test.zig does not hardcode the default install path', () => {
    expect(tests).not.toMatch(/zig-out\/bin\/assert_probe/);
  });

  it('every probe subprocess takes its argv[0] from the build-provided path', () => {
    const argvs = [...tests.matchAll(/\.argv\s*=\s*&\.\{\s*([^,}]+)/g)].map((m) => m[1]!.trim());
    expect(argvs.length).toBeGreaterThanOrEqual(3);
    for (const a of argvs) expect(a).toBe('assert_probe_path');
    expect(tests).toMatch(/const assert_probe_path\s*=\s*build_options\.assert_probe_path\s*;/);
  });

  it('build.zig feeds the built probe binary to the test module as an option', () => {
    expect(build).toMatch(/addOptionPath\(\s*"assert_probe_path"\s*,\s*assert_probe\.getEmittedBin\(\)\s*\)/);
    expect(build).toMatch(/addImport\(\s*"build_options"/);
  });
});
