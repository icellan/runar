import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import {
  runFoldEquivalence,
  runStatelessSigned,
  runStatefulSpend,
  testKey,
  isWitnessSignMarker,
  type WitnessArg,
  type WitnessSignMarker,
} from '../../packages/runar-testing/src/index.js';
import { compile } from '../../packages/runar-compiler/src/index.js';
import { RunarContract } from '../../packages/runar-sdk/src/contract.js';
import type { RunarArtifact } from '../../packages/runar-ir-schema/src/index.js';
import {
  assertNoContinuation,
  loadSource,
  placeholder,
  stateValue,
  spentOutpointHash,
  resolveCtorRecord,
  resolveCtorArray,
  resolveStatelessArgs,
  resolveStatefulArgs,
  type Spec,
  type SpendSpec,
} from './real-crypto-spec.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const TESTS_DIR = join(__dirname, '..', 'tests');

/** Decode a method-argument literal: bigint ("27n"), boolean, or bytes ("0x…"). */
function decodeArg(v: unknown): WitnessArg | WitnessSignMarker {
  if (typeof v === 'boolean') return v;
  if (typeof v === 'string') {
    if (/^-?\d+n$/.test(v)) return BigInt(v.slice(0, -1));
    if (v.startsWith('0x')) return Uint8Array.from(Buffer.from(v.slice(2), 'hex'));
  }
  // `{"signWith": "<key>"}` — resolved per fold mode inside the differential
  // oracle, so each mode signs over its own locking script.
  if (isWitnessSignMarker(v)) return v;
  throw new Error(`unencodable witness arg: ${JSON.stringify(v)}`);
}

/**
 * Decode a constructor-argument literal. The compiler + interpreter accept
 * bigint | boolean | string(hex), so byte strings become a bare hex string
 * (no 0x prefix) rather than a Uint8Array.
 */
function decodeCtor(v: unknown): bigint | boolean | string {
  if (typeof v === 'boolean') return v;
  if (typeof v === 'string') {
    if (/^-?\d+n$/.test(v)) return BigInt(v.slice(0, -1));
    if (v.startsWith('0x')) return v.slice(2);
  }
  throw new Error(`unencodable constructor arg: ${JSON.stringify(v)}`);
}

const NON_SPEC_JSON = new Set(['coverage-ledger.json']);
const specFiles = readdirSync(__dirname).filter(
  (f) => f.endsWith('.json') && !NON_SPEC_JSON.has(f),
);

describe('fold-OFF ≡ fold-ON execution equivalence (per witnessed fixture)', () => {
  for (const specFile of specFiles) {
    const spec = JSON.parse(readFileSync(join(__dirname, specFile), 'utf-8'));
    const fixtureDir = join(TESTS_DIR, spec.fixture);
    const srcCfg = JSON.parse(readFileSync(join(fixtureDir, 'source.json'), 'utf-8'));
    // Resolve the .runar.ts source path from source.json's `sources` map (paths
    // are relative to the fixture's directory), falling back to a bare `path`.
    const tsRel: string | undefined = srcCfg.sources?.['.runar.ts'] ?? srcCfg.path;
    if (!tsRel) throw new Error(`no .runar.ts source in ${spec.fixture}/source.json`);
    const srcPath = resolve(fixtureDir, tsRel);
    const source = readFileSync(srcPath, 'utf-8');
    const fileName = srcPath.split('/').pop()!;

    const ctor: Record<string, unknown> = {};
    for (const [k, val] of Object.entries(spec.constructorArgs ?? {})) ctor[k] = decodeCtor(val);

    // Group every declared spend (accept AND reject) by method — a fold that
    // changes accept/reject on EITHER kind of witness is a real fold bug.
    const byMethod = new Map<string, (WitnessArg | WitnessSignMarker)[][]>();
    for (const s of spec.spends) {
      const arr = byMethod.get(s.method) ?? [];
      arr.push((s.args as unknown[]).map(decodeArg));
      byMethod.set(s.method, arr);
    }

    describe(spec.fixture, () => {
      for (const [method, witnesses] of byMethod) {
        it(`${method}: fold-OFF ≡ fold-ON across ${witnesses.length} witness(es)`, () => {
          const r = runFoldEquivalence({ source, fileName, method, constructorArgs: ctor, witnesses });
          expect(
            r.equivalent,
            `FOLD DIVERGENCE in ${spec.fixture}.${method}: ${JSON.stringify(r.divergences)} foldOffHex=${r.foldOffHex} foldOnHex=${r.foldOnHex}`,
          ).toBe(true);
        });
      }
    });
  }
});

/**
 * F-0106: the real-crypto fixtures (`witnesses/real-crypto/`), fold-OFF.
 *
 * `real-crypto-execution.test.ts` runs every real-crypto spend on bytes the
 * harness compiles FRESH with constant folding ON, while most of those specs
 * pin the fold-OFF golden (`expected-script.hex`) in `goldenHashes`, and the
 * golden-provenance gate (`scripts/check-golden-provenance.mjs`, route A)
 * accepts that pin as execution evidence for a golden change. The plain
 * fold-equivalence lane above only walks the top-level `witnesses/*.json`, so
 * nothing executed the pinned golden for these fixtures, and nothing checked
 * fold-OFF against fold-ON for the stateful / signed / EC / PQ corpus. On
 * token-ft the two byte strings differ today, so the golden bytes were never
 * run at all.
 *
 * This lane closes that, per non-precompiled spec:
 *   1. every `goldenHashes` pin equals the sha256 of the committed file;
 *   2. the TS fold-OFF compile (no constructor args) equals
 *      `expected-script.hex` byte for byte (and, for a fixture flagged
 *      `foldOnMatchesGolden`, the fold-ON compile does too);
 *   3. every declared spend is replayed with `disableConstantFolding: true`
 *      on exactly those golden bytes (stateful: the deployed artifact's
 *      script IS the golden; stateless: the executed locking script IS the
 *      golden with the constructor args spliced in by the SDK), and must give
 *      the spec's verdict, reach the engine for a near-miss, match a
 *      `vmErrorPattern`, and for a stateful accept decode the hand-authored
 *      `expectedState`. `real-crypto-execution.test.ts` asserts the SAME
 *      `spec.expect` for the fold-ON bytes, so the two lanes together assert
 *      fold-OFF verdict == fold-ON verdict for every real-crypto spend.
 *
 * What this does NOT prove: `artifactReadback` / `templateHash` rows are
 * hand-derived for the fold-ON deployment and are not replayed here; the
 * stateless ANF-interpreter cross-check is fold-independent and stays in the
 * fold-ON lane; `precompiled-hex` specs (Go-only codegen) already execute the
 * committed golden as-is and have no TS fold-ON build to compare. Equality
 * with the golden says the bytes are the reviewed ones, not that they are
 * correct beyond the verdicts the specs declare.
 */
const RC_DIR = join(__dirname, 'real-crypto');
const RC_KINDS = new Set(['stateless-signed', 'stateful', 'precompiled-hex']);
const rcSpecs: Spec[] = readdirSync(RC_DIR)
  .filter((f) => f.endsWith('.json'))
  .map((f) => JSON.parse(readFileSync(join(RC_DIR, f), 'utf-8')) as Spec);

interface FoldOffGolden {
  golden: string;
  artifact: RunarArtifact;
}
const foldOffGoldenCache = new Map<string, FoldOffGolden>();
/** The committed golden and the TS fold-OFF artifact, which must equal it. */
function foldOffGolden(fixture: string): FoldOffGolden {
  const hit = foldOffGoldenCache.get(fixture);
  if (hit) return hit;
  const { source, fileName } = loadSource(fixture);
  const r = compile(source, { fileName, disableConstantFolding: true });
  expect(r.success, `${fixture}: fold-OFF compile failed`).toBe(true);
  const golden = readFileSync(join(TESTS_DIR, fixture, 'expected-script.hex'), 'utf-8').trim();
  expect(r.artifact!.script, `${fixture}: TS fold-OFF compile is not the committed expected-script.hex`).toBe(golden);
  const out = { golden, artifact: r.artifact! };
  foldOffGoldenCache.set(fixture, out);
  return out;
}

function expectedStateOf(s: SpendSpec, deployTxid: string | undefined): Record<string, unknown> {
  const want: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(s.expectedState!)) {
    const p = placeholder(v);
    if (p?.tag === 'pubkey') want[k] = testKey(p.key).pubKey;
    else if (p?.tag === 'pkh') want[k] = testKey(p.key).pubKeyHash;
    else if (p?.tag === 'spentOutpointHash') want[k] = spentOutpointHash(p.key, deployTxid);
    else want[k] = stateValue(v);
  }
  return want;
}

describe('real-crypto fixtures: fold-OFF golden replay (F-0106)', () => {
  it('every real-crypto spec has a known kind; only precompiled-hex is left out of this lane', () => {
    for (const sp of rcSpecs) expect(RC_KINDS.has(sp.kind), `${sp.fixture}: kind ${sp.kind}`).toBe(true);
    const replayed = rcSpecs.filter((sp) => sp.kind !== 'precompiled-hex');
    expect(replayed.length).toBeGreaterThan(0);
    // token-ft is the fixture whose fold-ON bytes differ from its golden.
    expect(replayed.map((sp) => sp.fixture)).toContain('token-ft');
  });

  // No real-crypto stateless fixture has fold-dependent bytes today (only the
  // stateful token-ft does), so this pins that runStatelessSigned honours
  // `disableConstantFolding` at all: same contract, both modes, the bytes must
  // differ and the verdicts must not. Contract taken from fold-execution.test.ts.
  it('runStatelessSigned honours disableConstantFolding (fold-dependent contract)', () => {
    const source = `
import { SmartContract, assert } from 'runar-lang';

export class FoldExec extends SmartContract {
  readonly base: bigint;
  constructor(base: bigint) { super(base); this.base = base; }
  public verify(x: bigint): void {
    assert(x === this.base + (-(2n) + -(3n)));
  }
}
`;
    const run = (x: bigint, disableConstantFolding: boolean) =>
      runStatelessSigned({
        source,
        fileName: 'FoldExec.runar.ts',
        method: 'verify',
        args: [x],
        constructorArgs: { base: 10n },
        checkInterpreter: false,
        disableConstantFolding,
      });
    const offOk = run(5n, true);
    const onOk = run(5n, false);
    expect(offOk.lockingHex, 'fold-OFF and fold-ON bytes must differ for this contract').not.toBe(onOk.lockingHex);
    expect([offOk.vmAccepted, onOk.vmAccepted]).toEqual([true, true]);
    expect([run(6n, true).vmAccepted, run(6n, false).vmAccepted]).toEqual([false, false]);
  });

  for (const spec of rcSpecs) {
    if (spec.kind === 'precompiled-hex') continue;

    describe(spec.fixture, () => {
      it('goldenHashes match disk; TS fold-OFF compile == expected-script.hex', () => {
        const dir = join(TESTS_DIR, spec.fixture);
        for (const [g, want] of Object.entries(spec.goldenHashes ?? {})) {
          const got = createHash('sha256').update(readFileSync(join(dir, g))).digest('hex');
          expect(got, `${spec.fixture}: goldenHashes["${g}"] is stale`).toBe(want);
        }
        foldOffGolden(spec.fixture);
        const cfg = JSON.parse(readFileSync(join(dir, 'source.json'), 'utf-8')) as { foldOnMatchesGolden?: boolean };
        if (cfg.foldOnMatchesGolden === true) {
          const { source, fileName } = loadSource(spec.fixture);
          const on = compile(source, { fileName, disableConstantFolding: false });
          expect(on.artifact?.script, `${spec.fixture}: foldOnMatchesGolden but fold-ON bytes differ`).toBe(
            foldOffGolden(spec.fixture).golden,
          );
        }
      });

      for (const s of spec.spends) {
        const label = `fold-OFF ${s.method}(${JSON.stringify(s.args)}) → ${s.expect}${
          s.tamperOutput ? ' [tamper]' : ''
        } [${s.note ?? ''}]`;
        it(label, async () => {
          const { source, fileName } = loadSource(spec.fixture);
          const { golden, artifact } = foldOffGolden(spec.fixture);
          if (spec.kind === 'stateless-signed') {
            const ctor = resolveCtorRecord(s.constructorArgs ?? spec.constructorArgs);
            const r = runStatelessSigned({
              source,
              fileName,
              method: s.method,
              args: resolveStatelessArgs(s.args),
              constructorArgs: ctor,
              checkInterpreter: false,
              disableConstantFolding: true,
            });
            // The executed bytes are the golden template with the spec's
            // constructor args spliced in the way a deployment does it.
            const deployed = new RunarContract(
              artifact,
              artifact.abi.constructor.params.map((p) => ctor[p.name]),
            ).getLockingScript();
            expect(r.lockingHex, `${spec.fixture}: executed bytes are not the golden`).toBe(deployed);
            expect(r.vmAccepted, `fold-OFF Spend: vmErr=${r.vmError}`).toBe(s.expect === 'accept');
            if (s.expect === 'reject' && s.vmErrorPattern !== undefined) {
              expect(r.reachedEngine, `harness error before the engine ran: ${r.vmError}`).toBe(true);
              expect(r.vmError ?? '').toMatch(new RegExp(s.vmErrorPattern, 'i'));
            }
            if (s.expect === 'reject' && s.cryptoNearMiss) expect(r.reachedEngine).toBe(true);
          } else {
            let attackerNewState: Record<string, unknown> | undefined;
            if (s.attackerNewState !== undefined) {
              attackerNewState = {};
              for (const [k, v] of Object.entries(s.attackerNewState)) attackerNewState[k] = stateValue(v);
            }
            const r = await runStatefulSpend({
              source,
              fileName,
              method: s.method,
              args: resolveStatefulArgs(s.args),
              constructorArgs: resolveCtorArray(s.constructorArgs ?? spec.constructorArgs),
              signerKey: s.signerKey ?? spec.signerKey ?? 'alice',
              lockTime: s.lockTime,
              sequence: s.sequence,
              satoshis: s.satoshis,
              deploySatoshis: s.deploySatoshis,
              tamperOutput: s.tamperOutput,
              attackerFieldWidths: s.attackerFieldWidths,
              truncatedCodePart: s.truncatedCodePart,
              attackerNewState,
              disableConstantFolding: true,
            });
            expect(r.artifact?.script, `${spec.fixture}: deployed artifact is not the golden`).toBe(golden);
            expect(r.vmAccepted, `fold-OFF Spend: vmErr=${r.vmError}`).toBe(s.expect === 'accept');
            if (s.expect === 'reject' && s.cryptoNearMiss) expect(r.reachedEngine).toBe(true);
            if (s.expect === 'accept' && !s.tamperOutput && s.expectedState !== undefined) {
              expect(
                r.continuationState,
                `${spec.fixture}.${s.method}: fold-OFF continuation state` +
                  (r.stateDecodeError ? ` — state decode error: ${r.stateDecodeError}` : ''),
              ).toEqual(expectedStateOf(s, r.deployTxid));
            }
            if (s.noContinuation) assertNoContinuation(`${spec.fixture}.${s.method} (fold-OFF)`, r);
          }
        });
      }
    });
  }
});
