import { describe, it, expect } from 'vitest';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { computeNewStateAndDataOutputs, executeStrict } from '../../packages/runar-sdk/src/index.js';
import type { ANFProgram } from '../../packages/runar-ir-schema/src/index.js';
import { enforceDriverGate } from './driver-gate.js';

// X-0044 round 2 (review B1): verifyRabinSig where the compiled script ABORTS.
//
// The compiled Rabin verifier (`rabin-codegen.ts`) has exactly two abort
// points, both OP_VERIFY, in this order:
//   1. padding >= 65536 (BUG-010: `OP_DUP OP_0 <65536> OP_WITHIN OP_VERIFY`);
//   2. sig >= n (F-368: `OP_DUP OP_3 OP_PICK OP_LESSTHAN OP_VERIFY`). After
//      the F-144 normalisation every operand is a non-negative number, so
//      n = 0 always trips this gate and OP_MOD never sees a zero modulus.
// Measured here on the real @bsv/sdk Spend engine: each abort vector below is
// REJECTED with "OP_VERIFY requires the top stack value to be truthy".
//
// Every SDK ANF interpreter used to answer `false` there, so a consumer such as
// `!verifyRabinSig(..)` or the any-of-N `verifyRabinSig(k1) || ...` pattern
// reported a spend VALID that the chain rejects. Each interpreter must now
// refuse these inputs (non-zero exit, no result) in lenient AND strict mode,
// and keep answering the in-range controls exactly as the script does.
//
// Not covered: operand widths above the script-number limit. That limit is
// height-dependent on a real node (750,000 bytes after Genesis, 32,000,000
// after Chronicle, `Spend.#scriptNumMaxSize`), so there is no single verdict
// to pin, and a vector at that size is megabytes of JSON. The interpreters do
// not model it.

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, '..', '..');
const DRIVERS_DIR = join(__dirname, 'drivers');

const N = 1852673427797059126777135760139020137744618460251467317973768694675137031965589n;
// rabinSign(RABIN_TEST_KEY, "reviewer abort probe") -> (SIG, padding 01).
const MSG = '72657669657765722061626f72742070726f6265';
const SIG = 451545779978544820266241187769137943128983754676903903596248078471394949077640n;
const OTHER = '582d3030343420726162696e2070726f6265';

const PAD_ABORT = 'verifyRabinSig: padding >= 65536, the script aborts here (OP_VERIFY)';
const SIG_ABORT = 'verifyRabinSig: sig >= n, the script aborts here (OP_VERIFY)';

type Program = 'single' | 'anyOf';
const PROGRAMS: Record<Program, { anf: string; source: string; fileName: string }> = {
  single: {
    anf: 'conformance/anf-interpreter/programs/rabin-verdict-probe.anf.json',
    source: 'conformance/anf-interpreter/programs/RabinVerdictProbe.runar.ts',
    fileName: 'RabinVerdictProbe.runar.ts',
  },
  anyOf: {
    anf: 'conformance/anf-interpreter/programs/rabin-any-of-probe.anf.json',
    source: 'conformance/anf-interpreter/programs/RabinAnyOfProbe.runar.ts',
    fileName: 'RabinAnyOfProbe.runar.ts',
  },
};

interface Vector {
  name: string;
  program: Program;
  state: Record<string, unknown>;
  ctor: (bigint | boolean)[];
  /** Positional method args (source order). */
  args: unknown[];
  /** The diagnostic of the abort, or null for an in-range control. */
  abort: string | null;
}

const single = (name: string, pk: bigint, msg: string, sig: bigint, padding: string, abort: string | null): Vector => ({
  name,
  program: 'single',
  state: { okValid: false, okInvalid: true },
  ctor: [pk, false, true],
  args: [msg, sig, padding, OTHER],
  abort,
});
const anyOf = (name: string, k1: bigint, k2: bigint, abort: string | null): Vector => ({
  name,
  program: 'anyOf',
  state: { ok: false },
  ctor: [k1, k2, false],
  args: [MSG, SIG, '01'],
  abort,
});

const VECTORS: Vector[] = [
  // The four review inputs.
  single('sig = n', N, MSG, N, '01', SIG_ABORT),
  single('padding 000001 (65536)', N, MSG, SIG, '000001', PAD_ABORT),
  single('pk = 0, sig = 0, empty padding', 0n, MSG, 0n, '', SIG_ABORT),
  anyOf('any-of-N: sig >= k1 = 77 aborts before k2 is tried', 77n, N, SIG_ABORT),
  // Variants.
  single('sig = honest + n', N, MSG, SIG + N, '01', SIG_ABORT),
  single('negative sig (its unsigned stack bytes exceed n)', N, MSG, -SIG, '01', SIG_ABORT),
  single('padding 00000100 (65536, wider operand)', N, MSG, SIG, '00000100', PAD_ABORT),
  single('padding ffffffff and sig = n: the padding gate fires first', N, MSG, N, 'ffffffff', PAD_ABORT),
  single('empty msg, empty padding, sig = n', N, '', N, '', SIG_ABORT),
  // In-range controls: an answer, not an abort.
  single('control: honest signature', N, MSG, SIG, '01', null),
  single('control: honest sig + 1', N, MSG, SIG + 1n, '01', null),
  single('control: padding ffff (65535)', N, MSG, SIG, 'ffff', null),
  single('control: padding 01000000 (1, trailing zero bytes)', N, MSG, SIG, '01000000', null),
  single('control: sig = n - 1', N, MSG, N - 1n, '01', null),
  single('control: empty msg, sig = 0, empty padding', N, '', 0n, '', null),
  anyOf('control any-of-N: k1 = n + 2, k2 = n', N + 2n, N, null),
];

const anfOf = (p: Program): ANFProgram =>
  JSON.parse(readFileSync(join(REPO_ROOT, PROGRAMS[p].anf), 'utf8')) as ANFProgram;

function namedArgs(v: Vector): Record<string, unknown> {
  const names = v.program === 'single' ? ['msg', 'sig', 'padding', 'otherMsg'] : ['msg', 'sig', 'padding'];
  return Object.fromEntries(names.map((n, i) => [n, v.args[i]]));
}

const enc = (x: unknown): unknown => (typeof x === 'bigint' ? `${x}n` : x);

function driverInput(v: Vector): string {
  return JSON.stringify({
    anfPath: PROGRAMS[v.program].anf,
    methodName: 'probe',
    currentState: v.state,
    args: Object.fromEntries(Object.entries(namedArgs(v)).map(([k, x]) => [k, enc(x)])),
    constructorArgs: v.ctor.map(enc),
  });
}

function tsReference(v: Vector, strict: boolean): Record<string, unknown> {
  const run = strict ? executeStrict : computeNewStateAndDataOutputs;
  return run(anfOf(v.program), 'probe', v.state, namedArgs(v), v.ctor).state;
}

describe('rabin verdict vs the compiled script (real Spend engine)', () => {
  it('has the four review inputs and controls', () => {
    expect(VECTORS.filter((v) => v.abort !== null).length).toBeGreaterThanOrEqual(4);
    expect(VECTORS.filter((v) => v.abort === null).length).toBeGreaterThanOrEqual(2);
  });

  for (const v of VECTORS) {
    it(`${v.name}: ${v.abort ? 'the script aborts' : 'the script answers what the TS reference answers'}`, async () => {
      const { runStatefulSpend } = await import('../../packages/runar-testing/src/oracle/real-crypto-execution.js');
      const p = PROGRAMS[v.program];
      const r = await runStatefulSpend({
        source: readFileSync(join(REPO_ROOT, p.source), 'utf8'),
        fileName: p.fileName,
        method: 'probe',
        args: v.args,
        constructorArgs: v.ctor,
        signerKey: 'alice',
        // An abort vector is built as an attacker who does not run the SDK
        // interpreter (it refuses), so the script's own guard is what rejects.
        ...(v.abort ? { attackerNewState: v.state } : {}),
      });
      if (v.abort) {
        expect(r.reachedEngine, `no call tx reached the engine: ${r.vmError}`).toBe(true);
        expect(r.vmAccepted).toBe(false);
        expect(r.vmError ?? '').toMatch(/OP_VERIFY/);
      } else {
        expect(r.vmError ?? '').toBe('');
        expect(r.vmAccepted).toBe(true);
        const ref = tsReference(v, false);
        for (const k of Object.keys(v.state)) {
          expect((r.continuationState as Record<string, unknown>)[k], `state.${k}`).toEqual(ref[k]);
        }
      }
    }, 120_000);
  }
});

describe('rabin verdict (TS SDK reference)', () => {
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
enforceDriverGate('rabin verdict abort', missing.map((d) => ({ name: d.name, setupHint: 'see drivers/PROTOCOL.md' })), process.env);

const TMP = mkdtempSync(join(tmpdir(), 'rabin-verdict-abort-'));

for (const d of drivers) {
  describe.skipIf(!isDriverAvailable(d))(`rabin verdict (${d.name} SDK)`, () => {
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
            for (const k of Object.keys(v.state)) expect(out.state[k], `state.${k}`).toEqual(ref[k]);
          }
        }, 120_000);
      }
    });
  });
}
