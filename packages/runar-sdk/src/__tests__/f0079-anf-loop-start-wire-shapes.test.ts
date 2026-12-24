/**
 * F-0079 (CL-BUG-481, AG-BUG-074 item 3): the SDK ANF interpreter's `loop` arm
 * used the wire value of `start` raw: `env[iterVar] = start + BigInt(i) * step`.
 *
 * The artifact is JSON on the wire. The TS compiler's `serializeArtifact`
 * (and the CLI) writes `start` as the string `"0n"`; the canonical ANF (and the Go tier's
 * artifact) writes it as the JSON number `0`. `RunarContract` documents loading
 * an artifact with plain `JSON.parse`, and hands `artifact.anf` to the
 * interpreter with no reviver. So:
 * - `"0n" + 0n` is string concatenation: every iterator read is wrong and the
 *   computed continuation state is wrong (the script then rejects the spend);
 * - `0 + 0n` throws `TypeError: Cannot mix BigInt and other types`.
 *
 * WHAT THIS PROVES: for a state-mutating loop body (`count += i`), the
 * interpreter computes the reference state (the in-memory, bigint-start ANF
 * that `compile()` returns) for `start` as an `"Nn"` string, a plain decimal
 * string, a JSON number (0, 3, negative), and a string beyond 2^53; that a
 * JSON-parsed artifact deploys and calls through `RunarContract` +
 * `MockProvider` (whose broadcast runs the real `@bsv/sdk` Spend), so the
 * interpreter's state matches what the script accepts; and that a malformed
 * `start` / `step` / `count` (non-numeric string, float, null, boolean, a JSON
 * number past 2^53 whose precision `JSON.parse` already lost) is refused with
 * an error naming the field instead of being run.
 *
 * WHAT THIS DOES NOT PROVE: anything about the six peer SDK interpreters
 * (they convert `start`, but several fall back to 0 on garbage or truncate to
 * i64; recorded as follow-ups in the F-0079 report); the other AG-BUG-074
 * items (BEEF, schema, `runar verify`, multi-contract txPreimage).
 */
import { describe, it, expect } from 'vitest';
import { compile } from 'runar-compiler';
import type { ANFProgram, RunarArtifact } from 'runar-ir-schema';
import { computeNewStateAndDataOutputs } from '../anf-interpreter.js';
import { RunarContract } from '../contract.js';
import { MockProvider } from '../providers/mock.js';
import { LocalSigner } from '../signers/local.js';
import { buildP2PKHScript } from '../script-utils.js';

const SIGNER_KEY = '1'.repeat(63) + '7';

function loopSource(init: string, bound: string): string {
  return `import { StatefulSmartContract, assert } from 'runar-lang';

class L extends StatefulSmartContract {
  count: bigint;

  constructor(count: bigint) {
    super(count);
    this.count = count;
  }

  public inc() {
    for (let i = ${init}; i < ${bound}; i++) {
      this.count = this.count + i;
    }
    assert(true);
  }
}`;
}

function compileArtifact(source: string): RunarArtifact {
  const result = compile(source, { fileName: 'L.runar.ts' });
  if (!result.artifact) {
    const errors = (result.diagnostics || [])
      .filter((d: { severity: string }) => d.severity === 'error')
      .map((d: { message: string }) => d.message);
    throw new Error(`Compile failed: ${errors.join('; ')}`);
  }
  return result.artifact;
}

/**
 * The artifact as a consumer loads it from disk: written with the compiler's
 * bigint replacer (`serializeArtifact` in runar-compiler's assembler.ts, which
 * the package index does not export: bigint -> "Nn"), read back with plain
 * JSON.parse and no reviver.
 */
function wireArtifact(source: string): RunarArtifact {
  const json = JSON.stringify(compileArtifact(source), (_k, v: unknown) =>
    typeof v === 'bigint' ? `${v}n` : v,
  );
  return JSON.parse(json) as RunarArtifact;
}

type LoopNode = { kind: 'loop'; start?: unknown; step?: unknown; count?: unknown };

function loopNode(anf: ANFProgram): LoopNode {
  const method = anf.methods.find((m) => m.name === 'inc')!;
  const found = method.body.find((b) => (b.value as { kind: string }).kind === 'loop');
  if (!found) throw new Error('no loop binding in inc');
  return found.value as unknown as LoopNode;
}

function withLoop(anf: ANFProgram, patch: Partial<LoopNode>): ANFProgram {
  const copy = JSON.parse(JSON.stringify(anf)) as ANFProgram;
  Object.assign(loopNode(copy), patch);
  return copy;
}

function run(anf: ANFProgram, count = 10n): Record<string, unknown> {
  return computeNewStateAndDataOutputs(anf, 'inc', { count }, {}).state;
}

/** Reference semantics: the in-memory ANF `compile()` returns (bigint start). */
function reference(source: string, patch: Partial<LoopNode> = {}): unknown {
  const anf = compileArtifact(source).anf!;
  Object.assign(loopNode(anf), patch);
  return run(anf).count;
}

describe('F-0079 — loop start wire shapes in the SDK ANF interpreter', () => {
  const ZERO = loopSource('0n', '3n');

  it('premise: the serialised artifact carries start as "0n" and the reference state is 13n', () => {
    expect(loopNode(wireArtifact(ZERO).anf!).start).toBe('0n');
    expect(reference(ZERO)).toBe(13n);
  });

  it('start "0n" (TS/Ruby artifact) computes count 10 -> 13', () => {
    expect(run(wireArtifact(ZERO).anf!).count).toBe(13n);
  });

  it('start 0 as a JSON number (Go artifact / canonical ANF) computes 13 without a TypeError', () => {
    expect(run(withLoop(wireArtifact(ZERO).anf!, { start: 0 })).count).toBe(13n);
  });

  it('start 3 (number, "3n", "3") computes 10 + 3 + 4 + 5 = 22', () => {
    const src = loopSource('3n', '6n');
    expect(reference(src)).toBe(22n);
    const anf = wireArtifact(src).anf!;
    expect(loopNode(anf).start).toBe('3n');
    expect(run(anf).count).toBe(22n);
    expect(run(withLoop(anf, { start: 3 })).count).toBe(22n);
    expect(run(withLoop(anf, { start: '3' })).count).toBe(22n);
  });

  it('negative start (number and "-2n") computes 10 - 2 - 1 + 0 = 7', () => {
    const anf = wireArtifact(ZERO).anf!;
    expect(reference(ZERO, { start: -2n })).toBe(7n);
    expect(run(withLoop(anf, { start: -2 })).count).toBe(7n);
    expect(run(withLoop(anf, { start: '-2n' })).count).toBe(7n);
  });

  it('a start beyond 2^53 as an "Nn" string keeps full precision', () => {
    const big = 9007199254740993n; // 2^53 + 1, not representable as a JS number
    const want = reference(ZERO, { start: big });
    expect(want).toBe(10n + 3n * big + 3n);
    expect(run(withLoop(wireArtifact(ZERO).anf!, { start: `${big}n` })).count).toBe(want);
  });

  it('count and step as JSON numbers or "Nn" strings run the same loop', () => {
    const anf = wireArtifact(ZERO).anf!;
    expect(run(withLoop(anf, { count: '3n', step: '1n' })).count).toBe(13n);
    expect(run(withLoop(anf, { count: 3, step: 1 })).count).toBe(13n);
    // countdown: start 2, step -1 -> i = 2, 1, 0
    expect(run(withLoop(anf, { start: 2, step: -1 })).count).toBe(13n);
    expect(run(withLoop(anf, { start: '2n', step: '-1n' })).count).toBe(13n);
  });

  it.each([
    ['non-numeric string', 'abc'],
    ['float string', '1.5n'],
    ['float number', 1.5],
    ['null', null],
    ['boolean', true],
    ['number past 2^53 (precision already lost)', 9007199254740993],
  ])('refuses a malformed start (%s)', (_label, start) => {
    const anf = withLoop(wireArtifact(ZERO).anf!, { start });
    expect(() => run(anf)).toThrow(/loop start/);
  });

  it.each([
    ['count', { count: 'three' }],
    ['count', { count: 2.5 }],
    ['count', { count: -1 }],
    ['count', { count: null }],
    ['step', { step: 'x' }],
    ['step', { step: 0.5 }],
    ['step', { step: null }],
  ])('refuses a malformed %s', (field, patch) => {
    const anf = withLoop(wireArtifact(ZERO).anf!, patch as Partial<LoopNode>);
    expect(() => run(anf)).toThrow(new RegExp(`loop ${field}`));
  });

  it('absent start/step (older ANF payloads) default to a zero-start counting-up loop', () => {
    const anf = wireArtifact(ZERO).anf!;
    const node = loopNode(anf);
    delete node.start;
    delete node.step;
    expect(run(anf).count).toBe(13n);
  });

  const withArtifactLoop = (art: RunarArtifact, patch: Partial<LoopNode>): RunarArtifact => ({
    ...art,
    anf: withLoop(art.anf!, patch),
  });

  it.each([
    ['start "0n" (TS/Ruby shape)', () => wireArtifact(ZERO), 13n],
    ['start 0 (Go/canonical shape)', () => withArtifactLoop(wireArtifact(ZERO), { start: 0 }), 13n],
    ['start "3n"', () => wireArtifact(loopSource('3n', '6n')), 22n],
    ['start 3', () => withArtifactLoop(wireArtifact(loopSource('3n', '6n')), { start: 3 }), 22n],
    ['start "-2n" (compiled negative start)', () => wireArtifact(loopSource('-2n', '1n')), 7n],
    ['start -2', () => withArtifactLoop(wireArtifact(loopSource('-2n', '1n')), { start: -2 }), 7n],
  ])('a JSON-parsed artifact with %s deploys and calls; the script accepts the computed state', async (_l, make, want) => {
    const signer = new LocalSigner(SIGNER_KEY);
    const provider = new MockProvider();
    provider.addUtxo(await signer.getAddress(), {
      txid: 'ee'.repeat(32),
      outputIndex: 0,
      satoshis: 1_000_000,
      script: buildP2PKHScript(await signer.getPublicKey()),
    });
    const contract = new RunarContract(make(), [10n] as unknown[]);
    contract.connect(provider, signer);
    await contract.deploy({ satoshis: 50_000 });
    await contract.call('inc', []);
    expect(contract.state.count).toBe(want);
  });
});
