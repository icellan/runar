import { describe, it, expect, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compile } from '../../packages/runar-compiler/src/index.js';
import { computeNewStateAndDataOutputs } from '../../packages/runar-sdk/src/index.js';
import { runStatelessSigned } from '../../packages/runar-testing/src/oracle/real-crypto-execution.js';
import type { ANFProgram } from '../../packages/runar-ir-schema/src/index.js';
import { enforceDriverGate } from './driver-gate.js';

// F-1420: `data[i]` on a ByteString (the `__array_access` ANF call), in every
// SDK ANF interpreter. It is the unsigned value of the byte at index i, and the
// script fails when there is no such byte.
//
// Every vector also runs through the compiled script on the real Spend engine,
// so an interpreter is held to the chain and not only to its peers. The program
// is compiled here and handed to the drivers through a temporary file.

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, '..', '..');
const DRIVERS_DIR = join(__dirname, 'drivers');

const STATEFUL = `import { StatefulSmartContract, ByteString } from 'runar-lang';
class ByteProbe extends StatefulSmartContract {
  out: bigint;
  constructor(out: bigint) { super(out); this.out = out; }
  public read(data: ByteString, i: bigint) { this.out = data[i]; }
}`;
const STATELESS = `import { SmartContract, assert, ByteString } from 'runar-lang';
class ByteIs extends SmartContract {
  readonly expected: bigint;
  constructor(expected: bigint) { super(expected); this.expected = expected; }
  public verify(data: ByteString, i: bigint) { assert(data[i] === this.expected); }
}`;

interface Vector { name: string; data: string; i: bigint; value: bigint | null }
const DATA = '007f80ff';
const vectors: Vector[] = [
  { name: 'byte 00', data: DATA, i: 0n, value: 0n },
  { name: 'byte 7f', data: DATA, i: 1n, value: 127n },
  { name: 'byte 80', data: DATA, i: 2n, value: 128n },
  { name: 'byte ff, the last one', data: DATA, i: 3n, value: 255n },
  { name: 'index equal to the length', data: DATA, i: 4n, value: null },
  { name: 'index past the length', data: DATA, i: 5n, value: null },
  { name: 'index -1', data: DATA, i: -1n, value: null },
  { name: 'index 2^32, not wrapped to 0', data: DATA, i: 4294967296n, value: null },
  { name: 'empty data', data: '', i: 0n, value: null },
];

const compiled = compile(STATEFUL, { fileName: 'ByteProbe.runar.ts' });
if (!compiled.success) throw new Error(JSON.stringify(compiled.diagnostics));
const anf = compiled.artifact!.anf as unknown as ANFProgram;
const BINDING = anf.methods
  .find((m) => m.name === 'read')!
  .body.find((b) => b.value.kind === 'call' && (b.value as { func: string }).func === '__array_access')!.name;

const diag = (v: Vector): string => `index ${v.i} is outside a ByteString of ${v.data.length / 2} bytes`;

interface Driver { name: string; argv: string[]; present: string; expect: (v: Vector) => string }
const jar = [
  join(DRIVERS_DIR, 'java', 'build', 'libs', 'runar-anf-driver.jar'),
  join(DRIVERS_DIR, 'java', 'build', 'libs', 'java-anf-driver.jar'),
].find(existsSync) ?? join(DRIVERS_DIR, 'java', 'build', 'libs', 'runar-anf-driver.jar');
const rustBin = join(DRIVERS_DIR, 'rust', 'target', 'release', 'runar-anf-driver-rust');
const zigBin = join(DRIVERS_DIR, 'zig', 'zig-out', 'bin', 'runar-anf-driver-zig');
const drivers: Driver[] = [
  { name: 'python', argv: ['python3', join(DRIVERS_DIR, 'python', 'driver.py')], present: join(DRIVERS_DIR, 'python', 'driver.py'), expect: diag },
  { name: 'ruby', argv: ['ruby', join(DRIVERS_DIR, 'ruby', 'driver.rb')], present: join(DRIVERS_DIR, 'ruby', 'driver.rb'), expect: diag },
  { name: 'go', argv: ['go', 'run', join(DRIVERS_DIR, 'go', 'driver.go')], present: join(DRIVERS_DIR, 'go', 'driver.go'), expect: diag },
  // Rust and Zig refuse through their abort channels, which carry no text.
  { name: 'rust', argv: [rustBin], present: rustBin, expect: () => `binding '${BINDING}'` },
  { name: 'java', argv: ['java', '-jar', jar], present: jar, expect: diag },
  { name: 'zig', argv: [zigBin], present: zigBin, expect: () => 'ScriptNumberError' },
];
const isDriverAvailable = (d: { present: string }): boolean => existsSync(d.present);
enforceDriverGate(
  'ByteString index',
  drivers.filter((d) => !isDriverAvailable(d)).map((d) => ({ name: d.name, setupHint: 'see drivers/PROTOCOL.md' })),
  process.env,
);

const TMP = mkdtempSync(join(tmpdir(), 'bytestring-index-'));
const anfPath = join(TMP, 'probe.anf.json');
writeFileSync(anfPath, JSON.stringify(anf, (_, v) => (typeof v === 'bigint' ? `${v}n` : v)));
afterAll(() => rmSync(TMP, { recursive: true, force: true }));

describe('ByteString index: the compiled script (real Spend engine)', () => {
  for (const v of vectors) {
    it(`${v.name}: ${v.value === null ? 'the script fails' : `is ${v.value} and nothing else`}`, () => {
      const accepts = (expected: bigint): boolean => {
        const r = runStatelessSigned({
          source: STATELESS,
          fileName: 'ByteIs.runar.ts',
          method: 'verify',
          args: [Uint8Array.from(Buffer.from(v.data, 'hex')), v.i],
          constructorArgs: { expected },
        });
        expect(r.reachedEngine).toBe(true);
        expect(r.interpreterAccepted, 'TestContract disagrees with the script').toBe(r.vmAccepted);
        return r.vmAccepted;
      };
      if (v.value !== null) expect(accepts(v.value)).toBe(true);
      // 0 and the sign-flipped reading are the wrong answers a tier could give.
      for (const wrong of [0n, -127n, 127n, 255n].filter((w) => w !== v.value)) expect(accepts(wrong)).toBe(false);
    });
  }
});

describe('ByteString index (TS SDK reference)', () => {
  for (const v of vectors) {
    it(`${v.name}: ${v.value === null ? 'refused' : v.value}`, () => {
      const run = () => computeNewStateAndDataOutputs(anf, 'read', { out: 7n }, { data: v.data, i: v.i }, [7n]);
      if (v.value === null) expect(run).toThrow(diag(v));
      else expect(run().state['out']).toBe(v.value);
    });
  }
});

for (const d of drivers) {
  describe.skipIf(!isDriverAvailable(d))(`ByteString index (${d.name} SDK)`, () => {
    vectors.forEach((v, n) => {
      it(`${v.name}: ${v.value === null ? 'refused' : v.value}`, () => {
        const file = join(TMP, `${d.name}-${n}.json`);
        writeFileSync(file, JSON.stringify({
          anfPath,
          methodName: 'read',
          currentState: { out: '7n' },
          args: { data: v.data, i: `${v.i}n` },
          constructorArgs: ['7n'],
        }));
        const res = spawnSync(d.argv[0]!, [...d.argv.slice(1), file], { cwd: REPO_ROOT, encoding: 'utf8', timeout: 120_000 });
        expect(res.error, `${d.name} could not run`).toBeUndefined();
        if (v.value === null) {
          expect(res.status, `${d.name} accepted ${v.name}: ${res.stdout}`).not.toBe(0);
          expect(res.stdout.trim()).toBe('');
          expect(res.stderr).toContain(d.expect(v));
        } else {
          expect(res.status, `${d.name} failed: ${res.stderr}`).toBe(0);
          expect((JSON.parse(res.stdout) as { state: { out: string } }).state.out).toBe(`${v.value}n`);
        }
      }, 120_000);
    });
  });
}
