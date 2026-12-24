import { describe, it, expect } from 'vitest';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { computeNewStateAndDataOutputs, executeStrict } from '../../packages/runar-sdk/src/index.js';
import type { ANFProgram } from '../../packages/runar-ir-schema/src/index.js';
import { enforceDriverGate } from './driver-gate.js';

// F-0712: verifyWOTS where the compiled script ABORTS.
//
// The compiled verifier (`wots-codegen.ts`) has exactly two abort points:
//   1. the 64-byte key is OP_SPLIT at 32, so a key SHORTER than 32 bytes
//      aborts (OP_SPLIT out of range);
//   2. the signature size is pinned by `OP_SIZE <2144> OP_EQUALVERIFY`
//      (R-135), so any other signature length aborts.
// Anything else is a boolean (OP_EQUAL of the recomputed root against
// pk[32..]); the well-formed cases are pinned by wots-verdict-probe.json and
// its script oracle in cross-interpreter.test.ts.
//
// Measured here on the real @bsv/sdk Spend engine: each abort vector below is
// REJECTED. Every SDK ANF interpreter must refuse these inputs (non-zero exit,
// no result) in lenient AND strict mode, with the shared diagnostic, and keep
// answering the controls exactly as the script does. Signatures and the key
// come from the TypeScript-signed vector file
// packages/runar-py/tests/vectors/wots_ts_signed.json (runar-testing
// `wotsSign`), not from any interpreter.

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, '..', '..');
const DRIVERS_DIR = join(__dirname, 'drivers');

const PROGRAM = {
  anf: 'conformance/anf-interpreter/programs/wots-verdict-probe.anf.json',
  source: 'conformance/anf-interpreter/programs/WotsVerdictProbe.runar.ts',
  fileName: 'WotsVerdictProbe.runar.ts',
};

const VEC = JSON.parse(
  readFileSync(join(REPO_ROOT, 'packages/runar-py/tests/vectors/wots_ts_signed.json'), 'utf8'),
) as { pk: string; cases: Array<{ name: string; msg: string; sig: string }> };
const VALID = VEC.cases.find((c) => c.name === 'valid message 1')!;
const PK = VEC.pk;
const MSG = VALID.msg;
const SIG = VALID.sig;
const FLIPPED = SIG.slice(0, 200) + (parseInt(SIG.slice(200, 202), 16) ^ 0x01).toString(16).padStart(2, '0') + SIG.slice(202);
const WRONG_KEY = PK.slice(0, -2) + (parseInt(PK.slice(-2), 16) ^ 0x01).toString(16).padStart(2, '0');

const SIG_ABORT = (n: number) => `verifyWOTS: signature is ${n} bytes, not 2144, the script aborts here (OP_EQUALVERIFY)`;
const KEY_ABORT = (n: number) =>
  `verifyWOTS: public key is ${n} bytes, shorter than the 32-byte pubSeed split, the script aborts here (OP_SPLIT)`;

interface Vector {
  name: string;
  /** Positional method args: msg, sig, flippedSig, wrongKey. */
  args: [string, string, string, string];
  /** The diagnostic of the abort, or null for a control. */
  abort: string | null;
}

const STATE = { okValid: false, okFlipped: true, okWrongKey: true };
const CTOR: (string | boolean)[] = [PK, false, true, true];

const VECTORS: Vector[] = [
  { name: 'truncated signature (2143 bytes)', args: [MSG, SIG.slice(0, -2), FLIPPED, WRONG_KEY], abort: SIG_ABORT(2143) },
  { name: 'signature with one extra byte (2145 bytes)', args: [MSG, SIG + '00', FLIPPED, WRONG_KEY], abort: SIG_ABORT(2145) },
  { name: '16-byte key', args: [MSG, SIG, FLIPPED, PK.slice(0, 32)], abort: KEY_ABORT(16) },
  { name: 'empty key', args: [MSG, SIG, FLIPPED, ''], abort: KEY_ABORT(0) },
  // Controls: an answer, not an abort.
  { name: 'control: valid, one-bit flip, wrong 64-byte key', args: [MSG, SIG, FLIPPED, WRONG_KEY], abort: null },
  { name: 'control: 32-byte key (empty root half) is false', args: [MSG, SIG, FLIPPED, PK.slice(0, 64)], abort: null },
  { name: 'control: 65-byte key is false', args: [MSG, SIG, FLIPPED, PK + '00'], abort: null },
];

const anf = (): ANFProgram => JSON.parse(readFileSync(join(REPO_ROOT, PROGRAM.anf), 'utf8')) as ANFProgram;

function namedArgs(v: Vector): Record<string, unknown> {
  const names = ['msg', 'sig', 'flippedSig', 'wrongKey'];
  return Object.fromEntries(names.map((n, i) => [n, v.args[i]]));
}

function driverInput(v: Vector): string {
  return JSON.stringify({
    anfPath: PROGRAM.anf,
    methodName: 'probe',
    currentState: STATE,
    args: namedArgs(v),
    constructorArgs: CTOR,
  });
}

function tsReference(v: Vector, strict: boolean): Record<string, unknown> {
  const run = strict ? executeStrict : computeNewStateAndDataOutputs;
  return run(anf(), 'probe', STATE, namedArgs(v), CTOR).state;
}

describe('wots verdict vs the compiled script (real Spend engine)', () => {
  it('has abort vectors for both gates and controls', () => {
    expect(VECTORS.filter((v) => v.abort?.includes('OP_EQUALVERIFY')).length).toBeGreaterThanOrEqual(1);
    expect(VECTORS.filter((v) => v.abort?.includes('OP_SPLIT')).length).toBeGreaterThanOrEqual(1);
    expect(VECTORS.filter((v) => v.abort === null).length).toBeGreaterThanOrEqual(1);
  });

  for (const v of VECTORS) {
    it(`${v.name}: ${v.abort ? 'the script aborts' : 'the script answers what the TS reference answers'}`, async () => {
      const { runStatefulSpend } = await import('../../packages/runar-testing/src/oracle/real-crypto-execution.js');
      const r = await runStatefulSpend({
        source: readFileSync(join(REPO_ROOT, PROGRAM.source), 'utf8'),
        fileName: PROGRAM.fileName,
        method: 'probe',
        args: v.args,
        constructorArgs: CTOR,
        signerKey: 'alice',
        // An abort vector is built as an attacker who does not run the SDK
        // interpreter (it refuses), so the script's own guard is what rejects.
        ...(v.abort ? { attackerNewState: STATE } : {}),
      });
      if (v.abort) {
        expect(r.reachedEngine, `no call tx reached the engine: ${r.vmError}`).toBe(true);
        expect(r.vmAccepted).toBe(false);
        expect(r.vmError ?? '').not.toBe('');
      } else {
        expect(r.vmError ?? '').toBe('');
        expect(r.vmAccepted).toBe(true);
        const ref = tsReference(v, false);
        for (const k of Object.keys(STATE)) {
          expect((r.continuationState as Record<string, unknown>)[k], `state.${k}`).toEqual(ref[k]);
        }
      }
    }, 120_000);
  }
});

describe('wots verdict (TS SDK reference)', () => {
  for (const v of VECTORS) {
    for (const strict of [false, true]) {
      it(`${v.name} (${strict ? 'strict' : 'lenient'})`, () => {
        if (v.abort) expect(() => tsReference(v, strict)).toThrow(v.abort);
        else expect(() => tsReference(v, strict)).not.toThrow();
      });
    }
  }
});

interface Driver {
  name: string;
  argv: string[];
  present: string;
  /** What the tier's stderr carries for an abort, given the shared diagnostic. */
  expect: (diag: string) => string;
}

const jar = [
  join(DRIVERS_DIR, 'java', 'build', 'libs', 'runar-anf-driver.jar'),
  join(DRIVERS_DIR, 'java', 'build', 'libs', 'java-anf-driver.jar'),
].find(existsSync) ?? join(DRIVERS_DIR, 'java', 'build', 'libs', 'runar-anf-driver.jar');
const rustBin = join(DRIVERS_DIR, 'rust', 'target', 'release', 'runar-anf-driver-rust');
const zigBin = join(DRIVERS_DIR, 'zig', 'zig-out', 'bin', 'runar-anf-driver-zig');
const same = (d: string) => d;

const drivers: Driver[] = [
  { name: 'python', argv: ['python3', join(DRIVERS_DIR, 'python', 'driver.py')], present: join(DRIVERS_DIR, 'python', 'driver.py'), expect: same },
  { name: 'ruby', argv: ['ruby', join(DRIVERS_DIR, 'ruby', 'driver.rb')], present: join(DRIVERS_DIR, 'ruby', 'driver.rb'), expect: same },
  { name: 'go', argv: ['go', 'run', join(DRIVERS_DIR, 'go', 'driver.go')], present: join(DRIVERS_DIR, 'go', 'driver.go'), expect: same },
  // Rust aborts through its AssertionFailureError channel, the diagnostic in
  // the binding name.
  { name: 'rust', argv: [rustBin], present: rustBin, expect: same },
  { name: 'java', argv: ['java', '-jar', jar], present: jar, expect: same },
  // Zig has no message channel: error.ScriptNumberError.
  { name: 'zig', argv: [zigBin], present: zigBin, expect: () => 'ScriptNumberError' },
];

const isDriverAvailable = (d: { present: string }): boolean => existsSync(d.present);
const missing = drivers.filter((d) => !isDriverAvailable(d));
enforceDriverGate('wots verdict abort', missing.map((d) => ({ name: d.name, setupHint: 'see drivers/PROTOCOL.md' })), process.env);

const TMP = mkdtempSync(join(tmpdir(), 'wots-verdict-abort-'));

for (const d of drivers) {
  describe.skipIf(!isDriverAvailable(d))(`wots verdict (${d.name} SDK)`, () => {
    VECTORS.forEach((v, i) => {
      for (const mode of ['lenient', 'strict'] as const) {
        it(`${v.name} (${mode})`, () => {
          const file = join(TMP, `${d.name}-${i}.json`);
          writeFileSync(file, driverInput(v));
          const res = spawnSync(d.argv[0]!, [...d.argv.slice(1), ...(mode === 'strict' ? ['--mode=strict'] : []), file], {
            cwd: REPO_ROOT,
            encoding: 'utf8',
            timeout: 120_000,
          });
          expect(res.error, `${d.name} could not run`).toBeUndefined();
          if (v.abort && d.name === 'rust' && mode === 'strict') {
            // Rust's abort channel is an AssertionFailureError. In strict mode
            // the driver prints it in the PROTOCOL.md failure shape (exit 0),
            // the diagnostic in the binding name -- a refusal, not a result.
            expect(res.status, res.stderr).toBe(0);
            const out = JSON.parse(res.stdout) as { error?: string; bindingName?: string };
            expect(out.error).toBe('AssertionFailureError');
            expect(out.bindingName ?? '').toContain(v.abort);
          } else if (v.abort) {
            expect(res.status, `${d.name} answered where the script aborts: ${res.stdout}`).not.toBe(0);
            expect(res.stdout.trim(), `${d.name} printed a result`).toBe('');
            expect(res.stderr).toContain(d.expect(v.abort));
          } else {
            expect(res.status, `${d.name} refused an in-range control: ${res.stderr}`).toBe(0);
            const out = JSON.parse(res.stdout) as { state: Record<string, unknown> };
            const ref = tsReference(v, mode === 'strict');
            for (const k of Object.keys(STATE)) expect(out.state[k], `state.${k}`).toEqual(ref[k]);
          }
        }, 120_000);
      }
    });
  });
}
