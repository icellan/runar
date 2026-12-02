// ---------------------------------------------------------------------------
// F-0087 — the LIVE Java one-shot path must fail closed.
//
// `java-one-shot.test.ts` pins the failure ladder of `buildJavaOneShotOutput`,
// but that helper is not what the runner executes: with the daemon disabled
// (`RUNAR_JAVA_DAEMON=0`, or a daemon that failed to start) `runJavaCompiler`
// goes through the shared native driver. That driver carried a Java-only
// `tolerateHexFailure` switch: a `--hex` stage that exited non-zero AFTER the
// IR was written came back as `success: true` with `scriptHex: ''`. The row
// still went red (compareScript rejects success-with-empty-hex), but the Java
// diagnostic was thrown away, the tier was counted as a successful compile,
// and the error named no tier's stderr.
//
// These tests drive `runJavaCompiler` itself against a stub `java` on PATH.
//
// Proves: on the one-shot path, (1) a non-zero `--hex` exit is reported as
// `success: false` carrying the compiler's own stderr, in both the
// single-spawn (`--emit-ir-to`) and the two-spawn fallback form; (2) an exit-0
// run that wrote an empty IR is a failure that names Java; (3) an exit-0 run
// with empty `--hex` stdout is a failure; (4) a good run still succeeds.
// Does not prove: anything about the daemon path (already strict, and the one
// CI uses), about the real Java compiler's behaviour on any fixture, or about
// how a whole runner invocation reports the failed row.
// ---------------------------------------------------------------------------

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, writeFileSync, chmodSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { runJavaCompiler } from '../runner.js';

const IR_JSON = JSON.stringify({ contract: 'Counter', bindings: [] });
const HEX = 'aabbccdd';
const DIAG = 'STUB-DIAG emit error: builtin frobnicate has no codegen';

// A stand-in for `java -jar <jar> …`. Behaviour is selected by STUB_MODE, which
// the runner's spawn inherits from process.env.
const STUB = `#!/bin/bash
if [ "$1" = "-version" ]; then exit 0; fi
ir_to=""; emit_ir=0; prev=""
for a in "$@"; do
  if [ "$prev" = "--emit-ir-to" ]; then ir_to="$a"; fi
  if [ "$a" = "--emit-ir" ]; then emit_ir=1; fi
  prev="$a"
done
case "$STUB_MODE" in
  ok)        printf '%s' '${IR_JSON}' > "$ir_to"; echo ${HEX}; exit 0 ;;
  hexfail)   printf '%s' '${IR_JSON}' > "$ir_to"; echo "${DIAG}" >&2; exit 1 ;;
  emptyhex)  printf '%s' '${IR_JSON}' > "$ir_to"; exit 0 ;;
  emptyir)   : > "$ir_to"; echo ${HEX}; exit 0 ;;
  twospawn)
    if [ -n "$ir_to" ]; then echo "unknown option: --emit-ir-to" >&2; exit 2; fi
    if [ "$emit_ir" = 1 ]; then echo '${IR_JSON}'; exit 0; fi
    echo "${DIAG}" >&2; exit 1 ;;
esac
echo "stub java: unexpected STUB_MODE '$STUB_MODE'" >&2; exit 99
`;

describe('F-0087 live Java one-shot path (runJavaCompiler, RUNAR_JAVA_DAEMON=0)', () => {
  const savedPath = process.env.PATH;
  const savedCwd = process.cwd();
  const savedDaemon = process.env.RUNAR_JAVA_DAEMON;
  let dir: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'f0087-'));
    // A jar the locator finds via <cwd>/runar-java.jar when none is built, so
    // the test never passes vacuously on "Java unavailable". The stub ignores
    // which jar it is handed.
    writeFileSync(join(dir, 'runar-java.jar'), '');
    writeFileSync(join(dir, 'java'), STUB);
    chmodSync(join(dir, 'java'), 0o755);
    process.chdir(dir);
    process.env.PATH = `${dir}:${savedPath ?? ''}`;
    process.env.RUNAR_JAVA_DAEMON = '0';
  });

  afterEach(() => {
    process.env.PATH = savedPath;
    if (savedDaemon === undefined) delete process.env.RUNAR_JAVA_DAEMON;
    else process.env.RUNAR_JAVA_DAEMON = savedDaemon;
    delete process.env.STUB_MODE;
    process.chdir(savedCwd);
    rmSync(dir, { recursive: true, force: true });
  });

  const compile = (mode: string) => {
    process.env.STUB_MODE = mode;
    return runJavaCompiler('// source is irrelevant to the stub\n', 'Counter.runar.ts');
  };

  it('keeps a genuinely successful run passing', async () => {
    const out = await compile('ok');
    expect(out).toBeDefined();
    expect(out!.error).toBeUndefined();
    expect(out!.success).toBe(true);
    expect(out!.scriptHex).toBe(HEX);
    expect(JSON.parse(out!.irJson)).toEqual({ bindings: [], contract: 'Counter' });
  });

  it('reports a non-zero --hex exit as a failure carrying the compiler diagnostic', async () => {
    const out = await compile('hexfail');
    expect(out).toBeDefined();
    // The regression: success === true with scriptHex === '' and no error.
    expect(out!.success).toBe(false);
    expect(out!.error).toContain(DIAG);
    expect(out!.error).toMatch(/exit(ed)? .*1/);
    expect(out!.scriptHex).toBe('');
  });

  it('reports exit-0 with an empty IR as a failure that names Java', async () => {
    const out = await compile('emptyir');
    expect(out).toBeDefined();
    expect(out!.success).toBe(false);
    expect(out!.error).toMatch(/java compiler reported success but produced empty IR/);
  });

  it('reports exit-0 with empty --hex stdout as a failure', async () => {
    const out = await compile('emptyhex');
    expect(out).toBeDefined();
    expect(out!.success).toBe(false);
    expect(out!.error).toMatch(/java .*wrote NOTHING to stdout/);
  });

  // Last on purpose: the stale-binary probe flips a module-level switch that
  // pins the Java tier to the two-spawn path for the rest of this process.
  it('reports a non-zero --hex exit on the two-spawn fallback too', async () => {
    const out = await compile('twospawn');
    expect(out).toBeDefined();
    expect(out!.success).toBe(false);
    expect(out!.error).toContain(DIAG);
    expect(out!.error).toMatch(/java --hex/);
  });
});
