// ---------------------------------------------------------------------------
// F-0182: `runar verify` with an artifact that predates
// `stateFields[].ctorParamIndex`.
//
// Such an artifact does not say which constructor argument seeds a state
// field, and the SDK refuses to build it, so verify cannot rebuild the locking
// script. Before this change it printed `Verification result: MISMATCH`
// followed by the SDK refusal, which claims the chain does not match when
// nothing was compared.
//
// What this proves: through `verifyCommand` itself (provider stubbed, no
// network), the honest deployment of a stateful contract verifies as MATCH
// with its current artifact; with the same artifact minus `ctorParamIndex`
// (the legacy shape, also with `initialValue: null`) verify prints the
// distinct `ARTIFACT OUTDATED` verdict, never MATCH or MISMATCH, and exits 1.
// What it does not prove: anything about other commands, or a live network.
// ---------------------------------------------------------------------------

import { describe, it, expect, vi, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { compile } from 'runar-compiler';
import { RunarContract, WhatsOnChainProvider } from 'runar-sdk';
import type { RunarArtifact } from 'runar-sdk';
import { verifyCommand } from '../commands/verify.js';

const SOURCE = `
import { StatefulSmartContract, assert } from 'runar-lang';

class Idx extends StatefulSmartContract {
  readonly fee: bigint = 10n;
  count: bigint;
  readonly limit: bigint;

  constructor(count: bigint, limit: bigint) {
    super(count, limit);
    this.count = count;
    this.limit = limit;
  }

  public inc() {
    this.count = this.count + 1n;
    assert(this.count <= this.limit);
  }
}
`;

function build(): RunarArtifact {
  const r = compile(SOURCE, { fileName: 'Idx.runar.ts' });
  if (!r.artifact) throw new Error(r.diagnostics.map((d) => d.message).join('; '));
  return r.artifact as unknown as RunarArtifact;
}

async function runVerify(artifact: unknown, script: string): Promise<{ exitCode: number; out: string }> {
  vi.restoreAllMocks();
  vi.spyOn(WhatsOnChainProvider.prototype, 'getTransaction').mockResolvedValue({
    txid: 'aa'.repeat(32),
    version: 1,
    inputs: [],
    outputs: [{ satoshis: 1000, script }],
    locktime: 0,
  });
  const logs: string[] = [];
  vi.spyOn(console, 'log').mockImplementation((...a: unknown[]) => { logs.push(a.map(String).join(' ')); });
  vi.spyOn(console, 'error').mockImplementation((...a: unknown[]) => { logs.push(a.map(String).join(' ')); });
  const p = path.join(os.tmpdir(), `runar-f0182-${process.pid}-${Math.random().toString(36).slice(2)}.json`);
  fs.writeFileSync(p, JSON.stringify(artifact, (_k, v) => (typeof v === 'bigint' ? `${v}n` : v), 2));
  const prev = process.exitCode;
  process.exitCode = 0;
  let exitCode: number;
  try {
    await verifyCommand('aa'.repeat(32), { artifact: p, network: 'testnet' });
  } finally {
    exitCode = Number(process.exitCode ?? 0);
    process.exitCode = prev;
    fs.unlinkSync(p);
  }
  return { exitCode, out: logs.join('\n') };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('F-0182: runar verify with an artifact that predates ctorParamIndex', () => {
  const artifact = build();
  const deployed = new RunarContract(artifact, [1n, 99n]).getLockingScript();

  it('control: the current artifact verifies the honest deployment as MATCH', async () => {
    const r = await runVerify(artifact, deployed);
    expect(r.out).toMatch(/Verification result: MATCH\b/);
    expect(r.exitCode).toBe(0);
  });

  for (const [label, patch] of [
    ['ctorParamIndex removed', {}],
    ['ctorParamIndex removed, initialValue null', { initialValue: null }],
  ] as const) {
    it(`legacy artifact (${label}): distinct verdict, exit 1, never MATCH/MISMATCH`, async () => {
      const legacy = JSON.parse(JSON.stringify(artifact, (_k, v) => (typeof v === 'bigint' ? `${v}n` : v)));
      delete legacy.stateFields[0].ctorParamIndex;
      Object.assign(legacy.stateFields[0], patch);
      const r = await runVerify(legacy, deployed);
      expect(r.out).toMatch(/Verification result: ARTIFACT OUTDATED/);
      expect(r.out).toMatch(/'count'.*predates ctorParamIndex/);
      expect(r.out).toMatch(/Recompile the contract and retry/);
      expect(r.out).not.toMatch(/MISMATCH|Verification result: MATCH/);
      expect(r.exitCode).toBe(1);
    });
  }
});
