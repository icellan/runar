/**
 * F-0098 — the Python integration suite's bsv-sdk floor, and stale venvs.
 *
 * Recorded defects (CL-BUG-324, AG-BUG-053):
 *
 *   (a) integration/python/requirements.txt pinned `bsv-sdk>=1.0`. bsv-sdk
 *       releases before 2.5.0 sighash the wrong scriptCode after OP_RETURN
 *       (bsv-blockchain/py-sdk#247) — every stateful Rúnar covenant input —
 *       and runar-py's MockProvider refuses to validate with them
 *       (`_MIN_BSV_SDK` in packages/runar-py/runar/sdk/provider.py). The
 *       >=1.0 pin let 2.4.0 satisfy the requirements file, which is how a
 *       host with 2.4.0 got 76 `BroadcastValidationUnavailable` failures.
 *   (b) integration/run-all.sh and integration/run-all-parallel.sh ran
 *       `pip install -r requirements.txt` only inside `if [ ! -d .venv ]`,
 *       so a venv created before the floor was raised kept its old bsv-sdk
 *       forever: raising the pin alone would never reach it.
 *
 *       The `integration:python` script in package.json was named for the
 *       same defect, but it is not affected: `[ -d .venv ] || (create) &&
 *       pip install` parses as `([ -d .venv ] || (create)) && pip install`
 *       in sh, so it already reinstalls into an existing venv. The third
 *       test below runs that exact fragment against a pre-existing venv to
 *       pin that behaviour, so a "cleanup" that moves the install inside the
 *       guard goes red.
 *
 * What this proves: the requirements file's bsv-sdk floor is at least the
 * floor MockProvider enforces (read from provider.py, not restated here);
 * neither shell runner gates the requirements install on the venv being
 * absent; the package.json setup fragment, run with a pre-existing venv whose
 * `pip` is a logging stub, does invoke `pip install -r requirements.txt`.
 *
 * What it does not prove: that pip actually upgrades an old bsv-sdk (that is
 * pip's documented behaviour for an unsatisfied `>=` requirement and is not
 * re-tested here); that the Python suites pass (CI runs them, with a fresh
 * unpinned `pip install bsv-sdk`); anything about LocalSigner's own lack of a
 * bsv-sdk version gate, privkey 0, or txPreimage binding in
 * anf_interpreter.py — those are separate defects outside this item.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync, mkdtempSync, mkdirSync, writeFileSync, chmodSync, rmSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const REPO = resolve(__dirname, '..');
const read = (rel: string) => readFileSync(join(REPO, rel), 'utf-8');

function parseVersion(v: string): number[] {
  return v.split('.').map((x) => Number.parseInt(x, 10));
}
function cmpVersion(a: number[], b: number[]): number {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const d = (a[i] ?? 0) - (b[i] ?? 0);
    if (d !== 0) return d;
  }
  return 0;
}

/** The floor MockProvider enforces, e.g. `_MIN_BSV_SDK = (2, 5, 0)`. */
function providerFloor(): number[] {
  const src = read('packages/runar-py/runar/sdk/provider.py');
  const m = src.match(/^_MIN_BSV_SDK\s*=\s*\(([^)]*)\)/m);
  expect(m, '_MIN_BSV_SDK not found in provider.py').not.toBeNull();
  return m![1]!.split(',').map((x) => Number.parseInt(x.trim(), 10));
}

/**
 * Lines that run `pip install ... -r requirements.txt` while inside an
 * `if ... .venv ...` block (tracking if/fi nesting).
 */
function venvGatedInstalls(script: string): { gated: string[]; ungated: string[] } {
  const gated: string[] = [];
  const ungated: string[] = [];
  const stack: boolean[] = []; // true = this `if` tests the venv
  for (const raw of script.split('\n')) {
    const line = raw.trim();
    if (line.startsWith('#')) continue;
    // Only an `if` that tests the venv directory's existence is a venv gate;
    // `if (cd python && .venv/bin/python -m pytest)` merely mentions .venv.
    if (/^if\b/.test(line)) stack.push(/-d\s+\S*\.venv\b/.test(line));
    if (/pip install\b.*-r\s+requirements\.txt/.test(line)) {
      (stack.some(Boolean) ? gated : ungated).push(line);
    }
    if (/^fi\b/.test(line)) stack.pop();
  }
  return { gated, ungated };
}

describe('F-0098: integration/python bsv-sdk floor and stale venvs', () => {
  it('requirements.txt floors bsv-sdk at (at least) the version MockProvider enforces', () => {
    const req = read('integration/python/requirements.txt');
    const line = req.split('\n').find((l) => /^\s*bsv-sdk\b/.test(l));
    expect(line, 'bsv-sdk missing from integration/python/requirements.txt').toBeDefined();
    const m = line!.match(/>=\s*([0-9][0-9.]*)/);
    expect(m, `bsv-sdk line has no >= floor: ${line}`).not.toBeNull();
    const floor = providerFloor();
    expect(
      cmpVersion(parseVersion(m![1]!), floor),
      `requirements.txt floor ${m![1]} < MockProvider floor ${floor.join('.')}`,
    ).toBeGreaterThanOrEqual(0);
  });

  for (const rel of ['integration/run-all.sh', 'integration/run-all-parallel.sh']) {
    it(`${rel} installs requirements.txt even when the venv already exists`, () => {
      const { gated, ungated } = venvGatedInstalls(read(rel));
      expect(gated, `requirements install gated on venv absence in ${rel}`).toEqual([]);
      expect(ungated.length, `no requirements install found in ${rel}`).toBeGreaterThan(0);
    });
  }

  // Review follow-up: run-all.sh runs under `set -euo pipefail`, so a bare
  // every-run `pip install` that fails aborted the WHOLE serial run (Ruby, Zig,
  // Java, wallet-client never ran, no summary). Executing the full script is
  // impractical (it boots regtest nodes), so this executes the script's own
  // Python section verbatim, under the same shell options, with stubbed pip
  // (fails) and python (logs). It must record one failure, not run pytest
  // against unverified deps, and fall through to the code after the section.
  // run-all-parallel.sh needs no equivalent: its python arm runs in a
  // per-language backgrounded subshell, so the same failure fails only python.
  it('integration/run-all.sh counts a failed requirements install as a Python failure and continues', () => {
    const src = read('integration/run-all.sh');
    const start = src.indexOf('echo "=== Python integration tests ==="');
    const end = src.indexOf('echo "=== Ruby integration tests ==="');
    expect(start, 'Python section not found').toBeGreaterThanOrEqual(0);
    expect(end, 'Ruby section not found').toBeGreaterThan(start);
    const section = src.slice(start, end);

    const dir = mkdtempSync(join(tmpdir(), 'f0098-'));
    try {
      const bin = join(dir, 'python', '.venv', 'bin');
      mkdirSync(bin, { recursive: true });
      const log = join(dir, 'calls.log');
      writeFileSync(join(bin, 'pip'), `#!/bin/sh\necho "pip $*" >> "${log}"\nexit 1\n`);
      writeFileSync(join(bin, 'python'), `#!/bin/sh\necho "python $*" >> "${log}"\nexit 0\n`);
      chmodSync(join(bin, 'pip'), 0o755);
      chmodSync(join(bin, 'python'), 0o755);
      const harness = `set -euo pipefail\nFAILED=0\n${section}\necho "REACHED FAILED=$FAILED"\n`;
      let out = '';
      try {
        out = execFileSync('bash', ['-c', harness], { cwd: dir, encoding: 'utf-8' });
      } catch (e) {
        out = String((e as { stdout?: string }).stdout ?? '');
      }
      expect(out, 'run aborted inside the Python section').toMatch(/REACHED FAILED=1/);
      expect(out).toMatch(/--- Python: FAILED ---/);
      const calls = readFileSync(log, 'utf-8');
      expect(calls).toMatch(/pip install .*-r requirements\.txt/);
      expect(calls, 'pytest ran despite a failed dependency install').not.toMatch(/pytest/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('package.json integration:python reinstalls requirements into an existing venv', () => {
    const pkg = JSON.parse(read('package.json')) as { scripts: Record<string, string> };
    const script = pkg.scripts['integration:python'];
    expect(script).toBeDefined();
    // `cd integration/python && <setup> && PYTHONPATH=... pytest`: run <setup> only.
    const setup = script!.replace(/^cd integration\/python && /, '').split(' && PYTHONPATH=')[0]!;
    expect(setup).toMatch(/requirements\.txt/);

    const dir = mkdtempSync(join(tmpdir(), 'f0098-'));
    try {
      mkdirSync(join(dir, '.venv', 'bin'), { recursive: true });
      const log = join(dir, 'pip.log');
      const pip = join(dir, '.venv', 'bin', 'pip');
      writeFileSync(pip, `#!/bin/sh\necho "$@" >> "${log}"\n`);
      chmodSync(pip, 0o755);
      execFileSync('sh', ['-c', setup], { cwd: dir });
      expect(readFileSync(log, 'utf-8')).toMatch(/install .*-r requirements\.txt/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
