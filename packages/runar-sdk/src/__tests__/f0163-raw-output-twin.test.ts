/**
 * F-0163: a raw or data output names no input.
 *
 * Every spend below is one transaction with two contract UTXOs, built by
 * `assembleMultiContractCall`, each input replayed on @bsv/sdk's Spend. The owner
 * should be paid once per input. The two UTXOs are of one contract, or of two
 * contracts that pay the same owner: a SIGHASH_SINGLE payout gives each input of
 * its own contract an output of its own, but another contract's output list can
 * still hold that output, so no sighash mode is exempt.
 *
 * Each refused shape is compiled twice: by the real compiler, which must refuse
 * it, and with the F-0163 verdict switched off through a module mock (D18 and D27
 * stay on, nothing else changes), where the drain must verify on every input. So a
 * row here fails both when the rule misses a drain and when it refuses a shape
 * for no reason. The other contract of a cross-contract row is compiled with the
 * rule on. The shapes the error text offers instead must pay honestly and refuse
 * the attack.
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
      return gate.off && v === 'unbound-output' ? undefined : v;
    },
  };
});

const OWNER = '33'.repeat(20);
const ATTACKER = '22'.repeat(20);
const p2pkh = (pkh: string) => `76a914${pkh}88ac`;

const OWNER_SCRIPT = "cat(cat(toByteString('76a914'), this.owner), toByteString('88ac'))";
const potSrc = (...methods: string[]) => `
import { StatefulSmartContract, assert, checkSig, hash160, extractAmount, cat, toByteString } from 'runar-lang';
import type { Addr, PubKey, Sig } from 'runar-lang';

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
/** What the error text offers: a signed method that declares no outputs. */
const CLOSE = `
  public close(sig: Sig, pk: PubKey) { assert(hash160(pk) == this.owner); assert(checkSig(sig, pk)); }`;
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

interface In { art?: RunarArtifact; method: string; args?: unknown[]; sats: number; changePKH?: string; change?: bigint }
type Outs = (art: RunarArtifact, utxos: UTXO[]) => MultiContractCallOutput[];

async function spend(art: RunarArtifact, ins: In[], outs: Outs): Promise<string[]> {
  const inputs = ins.map((i, k): MultiContractCallInput => {
    const a = i.art ?? art;
    const contract = new RunarContract(a, [0n, OWNER]);
    const hasChange = a.abi.methods.find((m) => m.name === i.method)!.params.some((p) => p.name === '_changePKH');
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
const SINGLES = ['SINGLE|FORKID', 'SINGLE|ANYONECANPAY|FORKID'];

describe('F-0163: refused, and a drain of one contract verifies on every input when the rule is off', () => {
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
          potSrc(payout(mode), extra, split(sib)), UNBOUND, PAYOUT_AND_SPLIT,
        ]);
      }
      rows.push([`${mode} raw only beside a data output, ${cls}`, potSrc(payout(mode), extra, LOG), UNBOUND, LOG_AND_PAYOUT]);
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

describe('F-0163: refused, and another contract that pays the same owner drains it when the rule is off', () => {
  for (const mode of SINGLES) {
    for (const [cls, extra] of [['no auto-continuation', ''], ['beside an auto-continuation', INCREMENT]] as const) {
      it(`payout() under ${mode}, split() of another contract, ${cls}`, async () => {
        const src = potSrc(payout(mode));
        const { art, errors } = tryCompile(src);
        expect(art).toBeFalsy();
        expect(errors).toHaveLength(1);
        expect(errors[0]).toContain(UNBOUND);

        // The other contract needs no rule switched off.
        const other = tryCompile(potSrc(split(), extra));
        expect(other.errors).toEqual([]);
        const b = other.art!;
        // 30,000 sat in; the owner is owed 10,000 by each contract and gets 10,000 in all.
        expect(await spend(withGateOff(src), [
          { method: 'payout', sats: 10_000 },
          { art: b, method: 'split', args: [10_000n], sats: 20_000, change: 9_000n },
        ], (_a, u) => [
          { satoshis: 10_000, script: p2pkh(OWNER) },
          { satoshis: 10_000, script: next(b, 0n, u[1]!) },
          { satoshis: 9_000, script: p2pkh(ATTACKER) },
        ])).toEqual(['ACCEPT', 'ACCEPT']);
      });
    }
  }

  // Control: a SINGLE payout holds against its own twin, so the rows above are the reason to refuse it.
  for (const mode of SINGLES) {
    it(`${mode}: two payouts of one contract cannot share an output`, async () => {
      expect(await spend(withGateOff(potSrc(payout(mode))), ...TWIN)).toEqual(['ACCEPT', 'reject']);
    });
  }
});

describe('F-0163: the shapes the error text offers', () => {
  it('addOutput beside the raw output, in a contract with an auto-continuation: a twin cannot share the outputs', async () => {
    const { art, errors } = tryCompile(potSrc(split(), INCREMENT));
    expect(errors).toEqual([]);
    const pay: In = { method: 'split', args: [5_000n], sats: 10_000, change: 4_000n };
    const outs: Outs = (a, u) => [
      { satoshis: 5_000, script: p2pkh(OWNER) }, { satoshis: 5_000, script: next(a, 0n, u[0]!) }, { satoshis: 4_000, script: p2pkh(ATTACKER) },
    ];
    // Alone there is no second input to pay the 4,000 sat of change.
    expect(await spend(art!, [{ ...pay, change: 0n }], (a, u) => outs(a, u).slice(0, 2))).toEqual(['ACCEPT']);
    expect(await spend(art!, [pay, pay], outs)).toEqual(['ACCEPT', 'reject']);
  });

  for (const [cls, extra] of [['no auto-continuation', split()], ['an auto-continuation', INCREMENT]] as const) {
    it(`a signed method that declares no outputs, in a contract with ${cls}: the owner closes, a stranger does not`, async () => {
      const { art, errors } = tryCompile(potSrc(extra, CLOSE));
      expect(errors).toEqual([]);
      const provider = new MockProvider();
      const fund = async (key: string) => {
        const signer = new LocalSigner(key);
        provider.addUtxo(await signer.getAddress(), {
          txid: key.slice(0, 64), outputIndex: 0, satoshis: 500_000, script: buildP2PKHScript(await signer.getPublicKey()),
        });
        return signer;
      };
      const owner = await fund('11'.repeat(32));
      const stranger = await fund('22'.repeat(32));
      const ownerPk = await owner.getPublicKey();
      const pkh = createHash('ripemd160').update(createHash('sha256').update(Buffer.from(ownerPk, 'hex')).digest()).digest('hex');
      const c = new RunarContract(art!, [0n, pkh]);
      await c.deploy(provider, owner, { satoshis: 10_000 });
      await expect(c.call('close', [null, ownerPk], provider, stranger, {})).rejects.toThrow(/refusing to broadcast invalid transaction/);
      const { txid } = await c.call('close', [null, ownerPk], provider, owner, {});
      expect(txid).toMatch(/^[0-9a-f]{64}$/);
    });
  }
});
