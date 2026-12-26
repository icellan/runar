/**
 * Real-crypto execution oracle (post-mortem remediation #1).
 *
 * Each `real-crypto/<fixture>.json` spec declares concrete spends that are
 * executed through @bsv/sdk's production `Spend` interpreter with REAL
 * secp256k1 — real DER signatures over the real BIP-143 sighash and, for
 * stateful contracts, a real state-continuation preimage synthesised by the
 * deploy→call SDK path. This closes the blind spot behind BUG-100 / #99 / #100
 * / #44: fixtures needing a signature or a tx-context preimage used to be
 * routed out to the coverage ledger (`coverage-ledger.json`, formerly split
 * across `crypto-exempt.json` / `harness-inapplicable.json`) and got NO real
 * execution — all seven tiers agreed on bytes nobody ever ran.
 *
 * Three spec kinds:
 *   - `stateless-signed` — a stateless SmartContract; `$sig` args are filled
 *     with real DER signatures; the accept path is additionally cross-checked
 *     against the ANF interpreter (source-vs-script agreement).
 *   - `stateful` — a StatefulSmartContract driven deploy→call through the SDK
 *     and re-validated on `Spend` (real checkPreimage + OP_CODESEPARATOR +
 *     optional user checkSig).
 *   - `precompiled-hex` (N-314) — a constructor-less stateless fixture whose
 *     `compilers` allowlist excludes ts (Go-only codegen), so nothing here can
 *     compile it. The COMMITTED `expected-script.hex` is executed as-is, with
 *     argument types read from the committed `expected-ir.json`, and the spec
 *     must content-pin that hex in `goldenHashes` — the pin is checked below,
 *     so a spec can never silently run bytes other than the ones it vouches for.
 *
 * Every spend asserts the REAL engine matches the declared expectation. Each
 * fixture carries ≥1 accept and ≥1 reject/near-miss (wrong key, wrong signer,
 * or a tampered continuation output → must fail). A `cryptoNearMiss` reject is
 * a script-only rejection (the interpreter models crypto with real-but-fixed
 * TEST_MESSAGE checks and cannot model an arbitrary tx-context rejection).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import {
  runStatelessSigned,
  runStatefulSpend,
  runPrecompiledHexSpend,
  testKey,
} from '../../packages/runar-testing/src/index.js';
import {
  assertNoContinuation,
  loadSource,
  placeholder,
  scalar,
  stateValue,
  spentOutpointHash,
  resolveCtorRecord,
  resolveCtorArray,
  resolveStatelessArgs,
  resolveStatefulArgs,
  hexOf,
  type Spec,
  type SpendSpec,
  type ArtifactReadback,
  type TemplateHashPin,
} from './real-crypto-spec.js';
import { extractConstructorArgs, matchesArtifact } from '../../packages/runar-sdk/src/script-utils.js';
import { MalformedScriptError } from '../../packages/runar-sdk/src/errors.js';
import { computeTemplateHash, resolveSlotLayout } from '../../packages/runar-sdk/src/slot-layout.js';
import type { RunarArtifact } from '../../packages/runar-ir-schema/src/index.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const TESTS_DIR = join(__dirname, '..', 'tests');
const SPEC_DIR = join(__dirname, 'real-crypto');

function bytesAt(hex: string, at: number, len: number): string {
  return hex.slice(at * 2, (at + len) * 2);
}

/**
 * The executed deploy script, read back through the SDK. The expectations are
 * the spec's own deploy args and hand-derived offsets — not anything the SDK
 * computed — and the script is the one the real Spend engine just accepted a
 * spend of, so a matchesArtifact / extractConstructorArgs that disagrees with
 * a real deployment, or that takes a script no deployment produces, fails.
 */
function checkArtifactReadback(
  label: string,
  rb: ArtifactReadback,
  artifact: RunarArtifact,
  lockingHex: string,
): void {
  for (const h of rb.holds) {
    const want = hexOf(h.was);
    expect(bytesAt(lockingHex, h.at, want.length / 2), `${label}: executed bytes at ${h.at}`).toBe(want);
  }
  expect(bytesAt(lockingHex, rb.codePartByteLength, 1), `${label}: OP_RETURN after the code part`).toBe('6a');

  expect(matchesArtifact(artifact, lockingHex), `${label}: the executed deployment must match`).toBe(true);
  const want: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(rb.constructorArgs)) {
    const ph = placeholder(v);
    want[k] = ph ? hexOf(v as Record<string, string>) : scalar(v);
  }
  expect(extractConstructorArgs(artifact, lockingHex), `${label}: constructor args read back`).toEqual(want);

  for (const t of rb.notDeployments) {
    let script = lockingHex;
    if (t.dropStateTail) script = script.slice(0, rb.codePartByteLength * 2);
    // Apply from the highest offset down so each `at` stays a deployed offset.
    for (const e of [...(t.edits ?? [])].sort((a, b) => b.at - a.at)) {
      const was = hexOf(e.was);
      expect(bytesAt(script, e.at, was.length / 2), `${label} ${t.name}: bytes at ${e.at}`).toBe(was);
      script = script.slice(0, e.at * 2) + hexOf(e.with) + script.slice(e.at * 2 + was.length);
    }
    expect(matchesArtifact(artifact, script), `${label} ${t.name}: not a deployment`).toBe(false);
    if (t.extractThrows) {
      expect(() => extractConstructorArgs(artifact, script), `${label} ${t.name}`).toThrow(MalformedScriptError);
    }
  }
}

const specFiles = readdirSync(SPEC_DIR).filter((f) => f.endsWith('.json'));

/** Per-test budget for a `precompiled-hex` spend only: the bn254-pairing golden
 *  is a ~4.7 MB script (~2.5 s per spend on @bsv/sdk Spend locally). Every other
 *  kind keeps the default timeout. */
const PRECOMPILED_TIMEOUT_MS = 120_000;

/** A crypto near-miss reject must be rejected BY THE SCRIPT GUARD on the real
 *  Spend engine, not by a harness/SDK error before the engine ran — otherwise a
 *  reject that fails for an unrelated SDK reason silently passes and the guard it
 *  was meant to exercise stops being tested (audit #12). */
function assertNearMissReachedEngine(
  fixture: string,
  s: SpendSpec,
  r: { reachedEngine?: boolean; vmError?: string },
): void {
  if (s.expect !== 'reject' || !s.cryptoNearMiss) return;
  expect(
    r.reachedEngine,
    `${fixture}.${s.method}: crypto near-miss reject must reach the Spend engine ` +
      `(reachedEngine=${r.reachedEngine}, vmErr=${r.vmError}) — a false here means it failed ` +
      `at the SDK/harness before the script guard ran (audit #12)`,
  ).toBe(true);
}

const hash256 = (hex: string): string => {
  const sha = (b: Buffer) => createHash('sha256').update(b).digest();
  return sha(sha(Buffer.from(hex, 'hex'))).toString('hex');
};

/**
 * The executed deployment, read back through resolveSlotLayout and
 * computeTemplateHash. The layout must agree with hand-derived bytes at
 * hand-derived offsets of the script the real Spend engine just accepted a
 * spend of, and the template hash must equal both the offline pin and the
 * hash of that executed code part with the declared value bytes cut out.
 */
function checkTemplateHash(
  label: string,
  pin: TemplateHashPin,
  artifact: RunarArtifact,
  lockingHex: string,
  constructorArgs: unknown[],
): void {
  const code = lockingHex.slice(0, pin.codePartByteLength * 2);
  expect(lockingHex.slice(pin.codePartByteLength * 2, pin.codePartByteLength * 2 + 2), `${label}: OP_RETURN`).toBe('6a');
  let excised = code;
  for (const sl of [...pin.slots].sort((a, b) => b.at - a.at)) {
    expect(code.slice(sl.at * 2, sl.at * 2 + sl.was.length), `${label}: executed bytes at ${sl.at}`).toBe(sl.was);
    excised = excised.slice(0, (sl.at + sl.pushHeaderBytes) * 2) + excised.slice(sl.at * 2 + sl.was.length);
  }
  expect(hash256(excised), `${label}: offline template-hash pin vs the executed code part`).toBe(pin.hash256);

  const layout = resolveSlotLayout(artifact, constructorArgs);
  expect(layout.codeByteLength, `${label}: resolved code length`).toBe(pin.codePartByteLength);
  expect(
    layout.slots.map((x) => ({
      param: x.name,
      at: x.byteOffset,
      encoding: x.encoding,
      byteLength: x.byteLength,
      pushHeaderBytes: x.pushHeaderBytes,
      valueByteOffset: x.valueByteOffset,
      valueByteLength: x.valueByteLength,
    })),
    `${label}: resolved slot layout`,
  ).toEqual(
    pin.slots.map((sl) => ({
      param: sl.param,
      at: sl.at,
      encoding: sl.encoding,
      byteLength: sl.was.length / 2,
      pushHeaderBytes: sl.pushHeaderBytes,
      valueByteOffset: sl.at + sl.pushHeaderBytes,
      valueByteLength: sl.was.length / 2 - sl.pushHeaderBytes,
    })),
  );
  expect(computeTemplateHash(artifact, constructorArgs), `${label}: computeTemplateHash`).toBe(pin.hash256);
}

/**
 * F-0233: the R1K1 wallet has two ways to spend, and its P-256 path is nearly
 * all of the locking script (about 955 KB). The spec only ever ran `recoverK1`,
 * which skips that code, so the fixture counted as executed while the P-256
 * verifier in it never ran. Each path needs an accept and a near-miss reject.
 */
describe('r1-k1-wallet covers both spending paths (F-0233)', () => {
  const spec: Spec = JSON.parse(readFileSync(join(SPEC_DIR, 'r1-k1-wallet.json'), 'utf-8'));
  const ir = JSON.parse(readFileSync(join(TESTS_DIR, 'r1-k1-wallet', 'expected-ir.json'), 'utf-8')) as {
    methods: { name: string; isPublic: boolean }[];
  };
  const methods = ir.methods.filter((m) => m.isPublic && m.name !== 'constructor').map((m) => m.name);

  it('the fixture has the two public methods this check is about', () => {
    expect(methods).toEqual(['spendR1', 'recoverK1']);
  });
  for (const method of methods) {
    it(`${method} has an accepted spend and a crypto near-miss reject`, () => {
      const spends = spec.spends.filter((s) => s.method === method);
      expect(spends.some((s) => s.expect === 'accept')).toBe(true);
      expect(spends.some((s) => s.expect === 'reject' && s.cryptoNearMiss === true)).toBe(true);
    });
  }
});

describe('real-crypto execution (source vs real @bsv/sdk Spend, fold-ON)', () => {
  for (const specFile of specFiles) {
    const spec: Spec = JSON.parse(readFileSync(join(SPEC_DIR, specFile), 'utf-8'));
    const { source, fileName } = loadSource(spec.fixture);

    describe(spec.fixture, () => {
      for (const s of spec.spends) {
        const label = `${s.method}(${JSON.stringify(s.args)}) → ${s.expect}${
          s.tamperOutput ? ' [tamper]' : ''
        } [${s.note ?? ''}]`;

        it(label, async () => {
          if (spec.kind === 'precompiled-hex') {
            const dir = join(TESTS_DIR, spec.fixture);
            const r = runPrecompiledHexSpend({
              scriptHex: readFileSync(join(dir, 'expected-script.hex'), 'utf-8'),
              irJson: readFileSync(join(dir, 'expected-ir.json'), 'utf-8'),
              method: s.method,
              args: resolveStatelessArgs(s.args) as (bigint | boolean | Uint8Array)[],
            });
            expect(r.vmAccepted, `real Spend: vmErr=${r.vmError}`).toBe(s.expect === 'accept');
            if (s.expect === 'reject') {
              // Every precompiled reject is a script rejection: no interpreter
              // runs, so a harness error must never pass for one.
              expect(r.reachedEngine, `harness error before the engine ran: ${r.vmError}`).toBe(true);
              if (s.vmErrorPattern !== undefined) {
                expect(r.vmError ?? '').toMatch(new RegExp(s.vmErrorPattern, 'i'));
              }
            }
          } else if (spec.kind === 'stateless-signed') {
            const r = runStatelessSigned({
              source,
              fileName,
              method: s.method,
              args: resolveStatelessArgs(s.args),
              constructorArgs: resolveCtorRecord(s.constructorArgs ?? spec.constructorArgs),
              checkInterpreter: s.checkInterpreter,
            });
            expect(r.vmAccepted, `real Spend: vmErr=${r.vmError} unlocking=${r.unlockingHex}`).toBe(
              s.expect === 'accept',
            );
            if (s.expect === 'reject' && s.vmErrorPattern !== undefined) {
              expect(r.reachedEngine, `harness error before the engine ran: ${r.vmError}`).toBe(true);
              expect(r.vmError ?? '').toMatch(new RegExp(s.vmErrorPattern, 'i'));
            }
            // Source-vs-script agreement where the interpreter is meaningful.
            if (r.interpreterAccepted !== undefined && !s.cryptoNearMiss) {
              expect(
                r.interpreterAccepted,
                `interpreter=${r.interpreterAccepted} vm=${r.vmAccepted} interpErr=${r.interpreterError}`,
              ).toBe(r.vmAccepted);
            }
            assertNearMissReachedEngine(spec.fixture, s, r);
          } else {
            const spendOpts = {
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
            };
            let attackerNewState: Record<string, unknown> | undefined;
            if (s.attackerNewState !== undefined) {
              // The attacker path exists only to put a REJECTED spend in front
              // of the engine; it must never manufacture an accept.
              expect(
                s.expect === 'reject' && s.cryptoNearMiss === true,
                `${spec.fixture}.${s.method}: attackerNewState is only valid on a cryptoNearMiss reject`,
              ).toBe(true);
              attackerNewState = {};
              for (const [k, v] of Object.entries(s.attackerNewState)) attackerNewState[k] = stateValue(v);
              // F-134 default stays fail-closed: the honest SDK refuses this
              // call before any transaction exists.
              const honest = await runStatefulSpend(spendOpts);
              expect(honest.vmAccepted).toBe(false);
              expect(honest.reachedEngine, `honest SDK must refuse before the engine: ${honest.vmError}`).toBe(false);
              expect(honest.vmError).toMatch(/the ANF interpreter could not evaluate the method body/);
            }
            const r = await runStatefulSpend({ ...spendOpts, attackerNewState });
            expect(r.vmAccepted, `real Spend: vmErr=${r.vmError}`).toBe(s.expect === 'accept');
            assertNearMissReachedEngine(spec.fixture, s, r);
            if (s.artifactReadback !== undefined) {
              expect(s.expect === 'accept' && !s.tamperOutput, 'artifactReadback is for an accepted spend').toBe(true);
              expect(r.vmAccepted).toBe(true);
              checkArtifactReadback(`${spec.fixture}.${s.method}`, s.artifactReadback, r.artifact!, r.lockingHex!);
            }
            if (s.templateHash !== undefined) {
              expect(s.expect === 'accept' && !s.tamperOutput, 'templateHash is for an accepted spend').toBe(true);
              checkTemplateHash(
                `${spec.fixture}.${s.method}`,
                s.templateHash,
                r.artifact!,
                r.lockingHex!,
                spendOpts.constructorArgs,
              );
            }
            // Independent state-VALUE check (audit #4): accept/reject is blind to
            // an ANF state-transition miscompile that produces the same wrong
            // state in both the SDK-built output and the covenant. Decode the
            // on-chain continuation state and compare to a hand-authored value.
            if (s.noContinuation && (s.expect !== 'accept' || s.expectedState !== undefined)) {
              throw new Error(
                `${spec.fixture}.${s.method}: "noContinuation" is for an accepted spend without "expectedState"`,
              );
            }
            if (s.expect === 'accept' && !s.tamperOutput) {
              if (s.noContinuation) {
                assertNoContinuation(`${spec.fixture}.${s.method}`, r);
              } else if (s.expectedState !== undefined) {
                const want: Record<string, unknown> = {};
                for (const [k, v] of Object.entries(s.expectedState)) {
                  const p = placeholder(v);
                  if (p?.tag === 'pubkey') want[k] = testKey(p.key).pubKey;
                  else if (p?.tag === 'pkh') want[k] = testKey(p.key).pubKeyHash;
                  else if (p?.tag === 'spentOutpointHash') want[k] = spentOutpointHash(p.key, r.deployTxid);
                  else want[k] = stateValue(v);
                }
                expect(
                  r.continuationState,
                  `${spec.fixture}.${s.method}: on-chain continuation state must equal the ` +
                    `hand-authored expectation (audit #4)` +
                    (r.stateDecodeError ? ` — state decode error: ${r.stateDecodeError}` : ''),
                ).toEqual(want);
              } else if (!s.noStateCheck) {
                throw new Error(
                  `${spec.fixture}: stateful accept spend "${s.method}" must declare ` +
                    `"expectedState" (independent state-value check, audit #4), or ` +
                    `"noContinuation": true for a terminal method, or set ` +
                    `"noStateCheck": true with a reason in "note"`,
                );
              } else {
                // "noStateCheck": true is an opt-OUT, not a free pass. Enforce
                // the same honesty requirement at RUN TIME that
                // coverage-claims.test.ts already enforces statically (audit
                // P2-3) — a non-empty "note" AND a non-empty "issue" field —
                // so the two gates can never silently diverge.
                if (typeof s.note !== 'string' || s.note.trim().length === 0) {
                  throw new Error(
                    `${spec.fixture}: stateful accept spend "${s.method}" sets ` +
                      `"noStateCheck": true but has no non-empty "note" explaining why`,
                  );
                }
                if (typeof s.issue !== 'string' || s.issue.trim().length === 0) {
                  throw new Error(
                    `${spec.fixture}: stateful accept spend "${s.method}" sets ` +
                      `"noStateCheck": true but has no non-empty "issue" field describing the follow-up`,
                  );
                }
              }
            }
          }
        }, spec.kind === 'precompiled-hex' ? PRECOMPILED_TIMEOUT_MS : undefined);
      }
    });
  }
});

// F-1345: `noContinuation` replaces the state check on terminal spends, so prove
// it can fail: a real accepted spend that re-creates the contract is refused.
describe('real-crypto "noContinuation" check (F-1345)', () => {
  const spendOf = (fixture: string, method: string, args: unknown[], constructorArgs: unknown[]) =>
    runStatefulSpend({
      ...loadSource(fixture),
      method,
      args: resolveStatefulArgs(args),
      constructorArgs: resolveCtorArray(constructorArgs),
      signerKey: 'alice',
    });
  const nftArgs = [{ $pubkey: 'alice' }, '01', '02'];

  it('refuses an accepted spend whose output re-creates the contract', async () => {
    const r = await spendOf('token-nft', 'transfer', [null, { $pubkey: 'bob' }, '1n'], nftArgs);
    expect(r.vmAccepted, r.vmError).toBe(true);
    expect(r.contractOutputs).toEqual([0]);
    expect(() => assertNoContinuation('transfer', r)).toThrow(/re-created at output\(s\) \[0\]/);
  });

  it('refuses a re-created contract at an output other than 0, and a spend with no evidence', () => {
    expect(() => assertNoContinuation('x', { contractOutputs: [1], continuationState: null })).toThrow(/\[1\]/);
    expect(() => assertNoContinuation('x', {})).toThrow(/accepted, untampered/);
  });

  it('passes for the terminal method of the same contract', async () => {
    const r = await spendOf('token-nft', 'burn', [null], nftArgs);
    expect(r.vmAccepted, r.vmError).toBe(true);
    expect(() => assertNoContinuation('burn', r)).not.toThrow();
  });
});

// N-314: a `precompiled-hex` spec is route (A) evidence for a golden nothing in
// TS can re-derive, so it must be held to the bytes it vouches for. Every such
// spec pins the CURRENT sha256 of the hex it executes (and of the IR it reads
// argument types from), and is only legal for a fixture whose `compilers`
// allowlist excludes ts — anywhere TS can compile the fixture, compiling fresh
// (`stateless-signed`) is the stronger check and must be used instead.
describe('real-crypto precompiled-hex specs pin the exact goldens they execute (N-314)', () => {
  const sha256 = (p: string) => createHash('sha256').update(readFileSync(p)).digest('hex');
  const precompiled = specFiles
    .map((f) => JSON.parse(readFileSync(join(SPEC_DIR, f), 'utf-8')) as Spec)
    .filter((sp) => sp.kind === 'precompiled-hex');

  it('at least one precompiled-hex spec exists (the bn254-pairing Go-only fixture)', () => {
    expect(precompiled.map((sp) => sp.fixture)).toContain('bn254-pairing');
  });

  for (const sp of precompiled) {
    it(`${sp.fixture}: goldenHashes equal the committed goldens; allowlist excludes ts`, () => {
      const dir = join(TESTS_DIR, sp.fixture);
      for (const g of ['expected-script.hex', 'expected-ir.json']) {
        expect(sp.goldenHashes?.[g], `${sp.fixture}: goldenHashes["${g}"]`).toBe(sha256(join(dir, g)));
      }
      const cfg = JSON.parse(readFileSync(join(dir, 'source.json'), 'utf-8')) as { compilers?: string[] };
      expect(Array.isArray(cfg.compilers), `${sp.fixture}: needs a "compilers" allowlist`).toBe(true);
      expect(cfg.compilers).not.toContain('ts');
    });
  }
});
