/**
 * F-0163: a raw or data output names no input.
 *
 * Every spend below is one transaction with two or three UTXOs of one contract,
 * built by `assembleMultiContractCall`, each input replayed on @bsv/sdk's Spend.
 * The owner should be paid once per input.
 *
 * Each refused shape is compiled twice: by the real compiler, which must refuse
 * it, and with the F-0163 verdict switched off through a module mock (D18 and D27
 * stay on, nothing else changes), where the drain must verify on every input. So a
 * row here fails both when the rule misses a drain and when it refuses a shape
 * for no reason. Each accepted shape must pay honestly and refuse the twin.
 *
 * Does not prove: the native tiers or --ir (conformance/negatives), a node's
 * relay rules, or anything about a method that pins its outputs by hand.
 */
import { describe, it, expect, vi } from 'vitest';
import { createHash } from 'node:crypto';
import { compile } from 'runar-compiler';
import type { RunarArtifact } from 'runar-ir-schema';
import { RunarContract } from '../contract.js';
import { MockProvider } from '../providers/mock.js';
import { LocalSigner } from '../signers/local.js';
import { buildP2PKHScript } from '../script-utils.js';
import { assembleMultiContractCall, dryRunMultiContractInput } from '../multi-contract.js';
import type { MultiContractCallInput, MultiContractCallOutput } from '../multi-contract.js';
import type { UTXO } from '../types.js';

const gate = vi.hoisted(() => ({ off: false }));
vi.mock('../../../runar-compiler/src/passes/continuation-rules.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../../runar-compiler/src/passes/continuation-rules.js')>();
  return {
    ...real,
    continuationVerdict: (...a: Parameters<typeof real.continuationVerdict>) => {
      const v = real.continuationVerdict(...a);
      return gate.off && (v === 'unbound-output' || v === 'aliased-output') ? undefined : v;
    },
  };
});

const OWNER = '33'.repeat(20);
const ATTACKER = '22'.repeat(20);
const p2pkh = (pkh: string) => `76a914${pkh}88ac`;

const OWNER_SCRIPT = "cat(cat(toByteString('76a914'), this.owner), toByteString('88ac'))";
const potSrc = (...methods: string[]) => `
import { StatefulSmartContract, assert, extractAmount, cat, toByteString } from 'runar-lang';
import type { Addr } from 'runar-lang';

class Pot extends StatefulSmartContract {
  count: bigint;
  readonly owner: Addr;

  constructor(count: bigint, owner: Addr) {
    super(count, owner);
    this.count = count;
    this.owner = owner;
  }
${methods.join('\n')}
}
`;
const directive = (mode: string) => (mode === '' ? '' : `\n  /** @sighash ${mode} */`);
/** Pays the whole input to the owner. */
const payout = (mode = '') => `${directive(mode)}
  public payout() { this.addRawOutput(extractAmount(this.txPreimage), ${OWNER_SCRIPT}); }`;
/** Pays part to the owner and keeps the rest in the contract. */
const split = (mode = '') => `${directive(mode)}
  public split(amount: bigint) {
    assert(amount > 0n);
    this.addRawOutput(amount, ${OWNER_SCRIPT});
    this.addOutput(extractAmount(this.txPreimage) - amount, this.count);
  }`;
/** Auto-continuation: the contract carries the hidden outpoint field. */
const INCREMENT = `
  public increment() { this.count++; }`;
/** Auto-continuation plus a data output to the owner. */
const LOG = `
  public log(amount: bigint) { this.count++; this.addDataOutput(amount, ${OWNER_SCRIPT}); }`;
const ARM = (arm: string) => `
  public payout() {
    if (this.count > 0n) { this.addOutput(extractAmount(this.txPreimage), this.count); }
    else { ${arm}(extractAmount(this.txPreimage), ${OWNER_SCRIPT}); }
  }`;

function tryCompile(src: string): { art?: RunarArtifact; errors: string[] } {
  const r = compile(src, { fileName: 'Pot.runar.ts' });
  return {
    art: r.artifact as unknown as RunarArtifact | undefined,
    errors: r.diagnostics.filter((d) => d.severity === 'error').map((d) => d.message),
  };
}

function withGateOff(src: string): RunarArtifact {
  gate.off = true;
  try {
    const { art, errors } = tryCompile(src);
    if (!art) throw new Error(errors.join('; '));
    return art;
  } finally {
    gate.off = false;
  }
}

/** The contract at `count`, bound to `spent` when the artifact carries the hidden field. */
function next(art: RunarArtifact, count: bigint, spent: UTXO): string {
  const c = new RunarContract(art, [0n, OWNER]);
  const state: Record<string, unknown> = { count };
  if (art.stateFields!.some((f) => f.name === '_spentOutpointHash')) {
    const vout = Buffer.alloc(4);
    vout.writeUInt32LE(spent.outputIndex);
    const wire = Buffer.concat([Buffer.from(spent.txid, 'hex').reverse(), vout]);
    state._spentOutpointHash = createHash('sha256').update(wire).digest('hex');
  }
  c.setState(state);
  return c.getLockingScript();
}

interface In { method: string; args?: unknown[]; sats: number; changePKH?: string; change?: bigint }
type Outs = (art: RunarArtifact, utxos: UTXO[]) => MultiContractCallOutput[];

async function spend(art: RunarArtifact, ins: In[], outs: Outs): Promise<string[]> {
  const inputs = ins.map((i, k): MultiContractCallInput => {
    const contract = new RunarContract(art, [0n, OWNER]);
    const hasChange = art.abi.methods.find((m) => m.name === i.method)!.params.some((p) => p.name === '_changePKH');
    return {
      contract, method: i.method, args: i.args ?? [],
      utxo: { txid: (0xc0 + k).toString(16).repeat(32), outputIndex: k, satoshis: i.sats, script: contract.getLockingScript() },
      ...(hasChange ? { changePKH: i.changePKH ?? ATTACKER, changeAmount: i.change ?? 0n } : {}),
    };
  });
  const as = await assembleMultiContractCall(inputs, outs(art, inputs.map((i) => i.utxo!)), { dryRun: false });
  return inputs.map((i, k) => (dryRunMultiContractInput(as.txHex, k, i.utxo!.script, i.utxo!.satoshis).valid ? 'ACCEPT' : 'reject'));
}

/** Two 10,000 sat inputs, one owner payout, 9,000 sat to the attacker. */
const TWIN: [In[], Outs] = [
  [{ method: 'payout', sats: 10_000, change: 9_000n }, { method: 'payout', sats: 10_000, change: 9_000n }],
  () => [{ satoshis: 10_000, script: p2pkh(OWNER) }, { satoshis: 9_000, script: p2pkh(ATTACKER) }],
];
/** payout@0 (10,000) and split(10,000)@1 (20,000) share output 0; 9,000 sat of 30,000 go to the attacker. */
const PAYOUT_AND_SPLIT: [In[], Outs] = [
  [{ method: 'payout', sats: 10_000 }, { method: 'split', args: [10_000n], sats: 20_000, change: 9_000n }],
  (art, u) => [
    { satoshis: 10_000, script: p2pkh(OWNER) },
    { satoshis: 10_000, script: next(art, 0n, u[1]!) },
    { satoshis: 9_000, script: p2pkh(ATTACKER) },
  ],
];
/** log(10,000)@0 and payout@1 share output 1: the data output `log` promised is never paid for. */
const LOG_AND_PAYOUT: [In[], Outs] = [
  [{ method: 'log', args: [10_000n], sats: 10_000 }, { method: 'payout', sats: 10_000 }],
  (art, u) => [{ satoshis: 10_000, script: next(art, 1n, u[0]!) }, { satoshis: 10_000, script: p2pkh(OWNER) }],
];

const UNBOUND = "method 'payout' declares a raw or data output on a path that reaches no addOutput()";
const aliased = (sibling: string) => `method 'payout' pays out under SIGHASH_SINGLE, but method '${sibling}' declares a raw or data output`;
const SINGLES = ['SINGLE|FORKID', 'SINGLE|ANYONECANPAY|FORKID'];

describe('F-0163: refused, and a drain verifies on every input when the rule is off', () => {
  const rows: [string, string, string, [In[], Outs]][] = [];
  for (const [cls, extra] of [['no auto-continuation', ''], ['beside an auto-continuation', INCREMENT]] as const) {
    for (const mode of ['', 'ALL|FORKID', 'ALL|ANYONECANPAY|FORKID']) {
      rows.push([`raw only, ${mode || 'default mode'}, ${cls}`, potSrc(payout(mode), extra), UNBOUND, TWIN]);
    }
    rows.push([`raw arm, ${cls}`, potSrc(ARM('this.addRawOutput'), extra), UNBOUND, TWIN]);
    rows.push([`data arm, ${cls}`, potSrc(ARM('this.addDataOutput'), extra), UNBOUND, TWIN]);
    for (const mode of SINGLES) {
      for (const sib of ['', 'ALL|ANYONECANPAY|FORKID']) {
        rows.push([
          `${mode} raw only beside split() under ${sib || 'the default mode'}, ${cls}`,
          potSrc(payout(mode), extra, split(sib)), aliased('split'), PAYOUT_AND_SPLIT,
        ]);
      }
      rows.push([`${mode} raw only beside a data output, ${cls}`, potSrc(payout(mode), extra, LOG), aliased('log'), LOG_AND_PAYOUT]);
    }
  }
  for (const [name, src, error, [ins, outs]] of rows) {
    it(name, async () => {
      const { art, errors } = tryCompile(src);
      expect(art).toBeFalsy();
      expect(errors).toHaveLength(1);
      expect(errors[0]).toContain(error);
      expect(await spend(withGateOff(src), ins, outs)).toEqual(['ACCEPT', 'ACCEPT']);
    });
  }
});

describe('F-0163: a SINGLE payout is accepted, and each input needs its own output', () => {
  for (const mode of SINGLES) {
    for (const [cls, extra] of [['no auto-continuation', ''], ['beside an auto-continuation', INCREMENT]] as const) {
      const art = () => {
        const r = tryCompile(potSrc(payout(mode), extra));
        expect(r.errors).toEqual([]);
        return r.art!;
      };
      const pay = (sats: number): In => ({ method: 'payout', sats });
      it(`${mode}, ${cls}: twin, triple and missing output are refused; a batch with two payouts is accepted`, async () => {
        const a = art();
        expect(await spend(a, ...TWIN)).toEqual(['ACCEPT', 'reject']);
        expect(await spend(a, [pay(10_000), pay(10_000), pay(10_000)], TWIN[1])).toEqual(['ACCEPT', 'reject', 'reject']);
        expect(await spend(a, [pay(10_000), pay(10_000)], () => [{ satoshis: 10_000, script: p2pkh(OWNER) }]))
          .toEqual(['ACCEPT', 'reject']);
        expect(await spend(a, [pay(10_000), pay(7_000)], () => [
          { satoshis: 10_000, script: p2pkh(OWNER) }, { satoshis: 7_000, script: p2pkh(OWNER) },
        ])).toEqual(['ACCEPT', 'ACCEPT']);
      });
      it(`${mode}, ${cls}: an honest call() passes the validating MockProvider`, async () => {
        const provider = new MockProvider();
        const signer = new LocalSigner('11'.repeat(32));
        provider.addUtxo(await signer.getAddress(), {
          txid: 'ab'.repeat(32), outputIndex: 0, satoshis: 500_000, script: buildP2PKHScript(await signer.getPublicKey()),
        });
        const c = new RunarContract(art(), [0n, OWNER]);
        await c.deploy(provider, signer, { satoshis: 10_000 });
        const { txid } = await c.call('payout', [], provider, signer, {});
        expect(txid).toMatch(/^[0-9a-f]{64}$/);
      });
      if (extra === '') continue;
      it(`${mode}: increment()@0 beside payout()@1 cannot take the payout`, async () => {
        const a = art();
        // The change output of increment() is the only one that can stand in for the payout, and
        // then both values are out: 10,000 back in the contract, 10,000 with the owner.
        expect(await spend(a,
          [{ method: 'increment', sats: 10_000, change: 9_000n }, pay(10_000)],
          (x, u) => [{ satoshis: 10_000, script: next(x, 1n, u[0]!) }, { satoshis: 9_000, script: p2pkh(ATTACKER) }],
        )).toEqual(['ACCEPT', 'reject']);
        expect(await spend(a,
          [{ method: 'increment', sats: 10_000, changePKH: OWNER, change: 10_000n }, pay(10_000)],
          (x, u) => [{ satoshis: 10_000, script: next(x, 1n, u[0]!) }, { satoshis: 10_000, script: p2pkh(OWNER) }],
        )).toEqual(['ACCEPT', 'ACCEPT']);
        // Swapped order: the continuation is not at a payout index, so nothing is shared.
        expect(await spend(a,
          [pay(10_000), { method: 'increment', sats: 10_000, change: 9_000n }],
          (x, u) => [{ satoshis: 10_000, script: next(x, 1n, u[1]!) }, { satoshis: 9_000, script: p2pkh(ATTACKER) }],
        )).toEqual(['reject', 'ACCEPT']);
      });
    }
  }
});
