// ---------------------------------------------------------------------------
// F-0338 — Java daemon failures in `--parser-only` are harness faults.
//
// In compile mode `runJavaCompiler` classifies a daemon that timed out, died,
// or was already stopped as a HARNESS fault (recordHarnessFault, so the CLI
// exits 2 and the run is marked "proves nothing"). The parse-only adapter
// caught the very same errors and returned an ordinary `success: false`
// parser failure with no fault recorded, so a dead JVM in the parser matrix
// exited 1 and was filed as a Java frontend conformance failure.
//
// These tests drive `runParseOnly('java', ...)` against a stub `java` on PATH
// that prints the daemon banner, reads the first request and exits without
// answering ("the daemon terminated while handling a parser-only request").
//
// Proves: (1) such a request is recorded as a java-daemon harness fault (the
// registry the CLI turns into exit 2 in --parser-only mode, index.ts) and the
// result error is tagged HARNESS; (2) a daemon that answers `ok:false` with a
// real parse error is still an ordinary parser failure with no fault; (3) the
// shared classifier recognises all four daemon infrastructure messages,
// including `daemon already stopped`, which `compile()` returns as an
// `ok:false` response rather than throwing.
// Does not prove: the process exit code of a whole `index.ts --parser-only`
// invocation (that wiring, `reportHarnessFaults() -> EXIT_HARNESS_FAILURE`,
// is unchanged and shared with compile mode), nor the 180s timeout path
// (same classifier, message-based; not waited on here).
// ---------------------------------------------------------------------------

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mkdtempSync, writeFileSync, chmodSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

const BANNER = '{"daemon":"ready"}';

// STUB_MODE=die: banner, read one request line, exit 1 with no answer.
// STUB_MODE=reject: banner, answer every request with ok:false + a parse error.
const STUB = `#!/bin/bash
if [ "$1" = "-version" ]; then exit 0; fi
echo '${BANNER}'
read -r line
case "$STUB_MODE" in
  die) echo "stub jvm: out of memory" >&2; exit 1 ;;
  reject)
    id=$(printf '%s' "$line" | sed -E 's/.*"id":([0-9]+).*/\\1/')
    echo "{\\"id\\":$id,\\"ok\\":false,\\"error\\":\\"Foo.runar.ts:1:1: syntax error\\"}"
    sleep 5 ;;
esac
`;

describe('F-0338 Java daemon failures in --parser-only', () => {
  const savedPath = process.env.PATH;
  const savedCwd = process.cwd();
  const savedDaemon = process.env.RUNAR_JAVA_DAEMON;
  let dir: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'f0338-'));
    writeFileSync(join(dir, 'runar-java.jar'), '');
    writeFileSync(join(dir, 'java'), STUB);
    chmodSync(join(dir, 'java'), 0o755);
    process.chdir(dir);
    process.env.PATH = `${dir}:${savedPath ?? ''}`;
    delete process.env.RUNAR_JAVA_DAEMON;
    // The daemon is a module-level singleton; each test needs a fresh one.
    vi.resetModules();
  });

  afterEach(async () => {
    process.env.PATH = savedPath;
    if (savedDaemon === undefined) delete process.env.RUNAR_JAVA_DAEMON;
    else process.env.RUNAR_JAVA_DAEMON = savedDaemon;
    delete process.env.STUB_MODE;
    process.chdir(savedCwd);
    rmSync(dir, { recursive: true, force: true });
  });

  it('records a daemon that exits mid-request as a harness fault, not a parser failure', async () => {
    process.env.STUB_MODE = 'die';
    const runner = await import('../runner.js');
    runner.resetHarnessFaults();
    try {
      const res = await runner.runParseOnly('java', {
        source: '// irrelevant to the stub\n',
        sourceFile: 'Foo.runar.ts',
      });
      expect(res).toBeDefined();
      expect(res!.success).toBe(false);
      expect(res!.error).toMatch(/^HARNESS: /);
      const faults = runner.getHarnessFaults();
      expect(faults).toHaveLength(1);
      expect(faults[0]!.cmd).toBe('java-daemon');
      expect(faults[0]!.detail).toMatch(/daemon exited unexpectedly/);
      expect(faults[0]!.detail).toContain('Foo.runar.ts');
    } finally {
      await runner.shutdownJavaDaemon();
      runner.resetHarnessFaults();
    }
  });

  it('keeps a real parse rejection an ordinary parser failure with no fault', async () => {
    process.env.STUB_MODE = 'reject';
    const runner = await import('../runner.js');
    runner.resetHarnessFaults();
    try {
      const res = await runner.runParseOnly('java', {
        source: '// irrelevant to the stub\n',
        sourceFile: 'Foo.runar.ts',
      });
      expect(res).toBeDefined();
      expect(res!.success).toBe(false);
      expect(res!.error).toContain('syntax error');
      expect(res!.error).not.toMatch(/HARNESS/);
      expect(runner.getHarnessFaults()).toHaveLength(0);
    } finally {
      await runner.shutdownJavaDaemon();
      runner.resetHarnessFaults();
    }
  });

  it('classifies every daemon infrastructure message, including "already stopped"', async () => {
    const runner = await import('../runner.js');
    runner.resetHarnessFaults();
    const infra = [
      'Java daemon timeout after 180s on /x/Foo.runar.ts',
      'Java daemon exited unexpectedly with code 137: ',
      'Java daemon banner timeout (10s)',
      'daemon already stopped',
    ];
    for (const message of infra) {
      const out = runner.classifyJavaDaemonFailure(message, 'Foo.runar.ts', 1);
      expect(out.harness, message).toBe(true);
      expect(out.error, message).toBe(`HARNESS: ${message}`);
    }
    expect(runner.getHarnessFaults()).toHaveLength(infra.length);
    runner.resetHarnessFaults();

    const real = runner.classifyJavaDaemonFailure('Foo.runar.ts:1:1: syntax error', 'Foo.runar.ts', 1);
    expect(real).toEqual({ harness: false, error: 'Foo.runar.ts:1:1: syntax error' });
    expect(runner.getHarnessFaults()).toHaveLength(0);
  });
});
