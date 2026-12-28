/**
 * A SIGHASH_SINGLE continuation shared with another contract.
 *
 * SINGLE gives every input of ONE contract an output of its own, but another
 * contract's output list can still hold that output. A contract that pays exactly
 * the covenant's next-state script at the covenant's input index then satisfies
 * both inputs with one output, and the difference leaves as anyone's change.
 *
 * Every SINGLE continuation therefore names the outpoint it spends, in the hidden
 * `_spentOutpointHash` state field. A script the other contract fixed beforehand
 * (a fresh instance, or the state another UTXO reached) cannot name it.
 *
 * Every row is one transaction built by `assembleMultiContractCall`, each input
 * replayed on @bsv/sdk's Spend.
 *
 * Limit, asserted below: a payer that names this very outpoint, or lets the spender
 * choose the script, can still share the output. Nothing in the covenant's own
 * script can prevent that, because a covenant sees outputs and not who else pays them.
 *
 * Does not prove: the native tiers' lowering (conformance goldens do), or relay rules.
 */
import { describe, it, expect } from 'vitest';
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

const FIELD = '_spentOutpointHash';
const ATTACKER = '22'.repeat(20);
const p2pkh = (pkh: string) => `76a914${pkh}88ac`;

const line = (method: string) => `
import { StatefulSmartContract, assert, extractAmount } from 'runar-lang';

class Line extends StatefulSmartContract {
  count: bigint;

  constructor(count: bigint) {
    super(count);
    this.count = count;
  }

  ${method}
}
`;
const step = (directive: string, body = 'this.count++;') =>
  line(`${directive === '' ? '' : `/** @sighash ${directive} */\n  `}public step() { ${body} }`);

/** Pays `amount` to a script fixed at deploy and keeps the rest. */
const funderSrc = (first: 'pay' | 'keep', tick: boolean) => {
  const pay = 'this.addRawOutput(amount, this.target);';
  const keep = 'this.addOutput(extractAmount(this.txPreimage) - amount, this.n);';
  return `
import { StatefulSmartContract, assert, extractAmount } from 'runar-lang';
import type { ByteString } from 'runar-lang';

class Funder extends StatefulSmartContract {
  n: bigint;
  readonly target: ByteString;

  constructor(n: bigint, target: ByteString) {
    super(n, target);
    this.n = n;
    this.target = target;
  }

  public fund(amount: bigint) {
    assert(amount > 0n);
    ${first === 'pay' ? pay + '\n    ' + keep : keep + '\n    ' + pay}
  }
  ${tick ? 'public tick() { this.n++; }' : ''}
}
`;
};

function build(src: string, name: string): RunarArtifact {
  const r = compile(src, { fileName: `${name}.runar.ts` });
  if (!r.artifact) throw new Error(r.diagnostics.map((d) => d.message).join('; '));
  return r.artifact as unknown as RunarArtifact;
}

function outpointHash(u: { txid: string; outputIndex: number }): string {
  const vout = Buffer.alloc(4);
  vout.writeUInt32LE(u.outputIndex);
  return createHash('sha256').update(Buffer.from(u.txid, 'hex').reverse()).update(vout).digest('hex');
}

/** `art` holding `state`, bound to `spent` (or as deployed) when it carries the hidden field. */
function scriptOf(art: RunarArtifact, args: unknown[], state: Record<string, unknown>, spent?: UTXO): string {
  const c = new RunarContract(art, args);
  const binds = art.stateFields!.some((f) => f.name === FIELD);
  c.setState(binds && spent ? { ...state, [FIELD]: outpointHash(spent) } : state);
  return c.getLockingScript();
}

const outpoint = (k: number) => ({ txid: (0xa0 + k).toString(16).repeat(32), outputIndex: k });

/** The covenant's UTXO at count 0: as deployed, or already spent once before. */
function lineUtxo(art: RunarArtifact, history: 'fresh' | 'spent before'): UTXO {
  const before = { ...outpoint(7), satoshis: 0, script: '' };
  return {
    ...outpoint(1), satoshis: 10_000,
    script: scriptOf(art, [0n], { count: 0n }, history === 'fresh' ? undefined : before),
  };
}

async function verdicts(inputs: MultiContractCallInput[], outputs: MultiContractCallOutput[]): Promise<string[]> {
  const { txHex } = await assembleMultiContractCall(inputs, outputs, { dryRun: false });
  return inputs.map((inp, k) =>
    dryRunMultiContractInput(txHex, k, inp.utxo!.script, inp.utxo!.satoshis).valid ? 'ACCEPT' : 'reject');
}

/**
 * 30,000 sat go in, one 10,000 sat output comes out at the Line's index, 9,000 sat go
 * to the attacker. Two layouts: that output is the Line's own continuation, or it is
 * the payer's target. The drain is a layout both inputs accept.
 */
async function drain(
  lineArt: RunarArtifact, utxo: UTXO, target: string, order: 'line first' | 'funder first', tick: boolean,
): Promise<{ line: string; funder: string }[]> {
  const lineFirst = order === 'line first';
  const art = build(funderSrc(lineFirst ? 'pay' : 'keep', tick), 'Funder');
  const fUtxo: UTXO = { ...outpoint(2), satoshis: 20_000, script: scriptOf(art, [0n, target], { n: 0n }) };
  const lineIn: MultiContractCallInput = { contract: new RunarContract(lineArt, [0n]), method: 'step', args: [], utxo };
  const fundIn: MultiContractCallInput = {
    contract: new RunarContract(art, [0n, target]), method: 'fund', args: [10_000n], utxo: fUtxo,
    changePKH: ATTACKER, changeAmount: 9_000n,
  };
  const paid = { satoshis: 10_000, script: scriptOf(lineArt, [0n], { count: 1n }, utxo) };
  const kept = { satoshis: 10_000, script: scriptOf(art, [0n, target], { n: 0n }, fUtxo) };
  const change = { satoshis: 9_000, script: p2pkh(ATTACKER) };
  const results: { line: string; funder: string }[] = [];
  for (const shared of [paid, { satoshis: 10_000, script: target }]) {
    const v = await verdicts(
      lineFirst ? [lineIn, fundIn] : [fundIn, lineIn],
      lineFirst ? [shared, kept, change] : [kept, shared, change],
    );
    results.push(lineFirst ? { line: v[0]!, funder: v[1]! } : { line: v[1]!, funder: v[0]! });
  }
  return results;
}

/** Each side accepts its own output and refuses the other's. */
const NOT_SHARED = [{ line: 'ACCEPT', funder: 'reject' }, { line: 'reject', funder: 'ACCEPT' }];
const SHARED = { line: 'ACCEPT', funder: 'ACCEPT' };

const LINES: Record<string, string> = {
  'default (SINGLE)': step(''),
  'ALL|ANYONECANPAY, compiled as SINGLE|ANYONECANPAY': step('ALL|ANYONECANPAY|FORKID'),
  'explicit SINGLE': step('SINGLE|FORKID'),
  'explicit SINGLE + addOutput': step('SINGLE|FORKID', 'this.addOutput(extractAmount(this.txPreimage), this.count + 1n);'),
  'explicit SINGLE|ANYONECANPAY + addOutput':
    step('SINGLE|ANYONECANPAY|FORKID', 'this.addOutput(extractAmount(this.txPreimage), this.count + 1n);'),
};

describe('a SINGLE continuation cannot be the output another contract pays', () => {
  for (const [name, src] of Object.entries(LINES)) {
    const art = build(src, 'Line');
    for (const history of ['fresh', 'spent before'] as const) {
      for (const order of ['line first', 'funder first'] as const) {
        for (const tick of [false, true]) {
          it(`${name}; ${history}; ${order}${tick ? '; payer with an auto-continuation method' : ''}`, async () => {
            const utxo = lineUtxo(art, history);
            const targets = {
              'a fresh instance at count 1': scriptOf(art, [0n], { count: 1n }),
              'count 1 reached from another UTXO': scriptOf(art, [0n], { count: 1n }, { ...outpoint(5), satoshis: 0, script: '' }),
            };
            for (const [what, target] of Object.entries(targets)) {
              const r = await drain(art, utxo, target, order, tick);
              expect(r, what).toEqual(NOT_SHARED);
            }
          });
        }
      }
    }

    it(`${name}: carries the field last, zero at deploy, outside the constructor`, () => {
      expect(art.stateFields!.at(-1)!.name).toBe(FIELD);
      expect(art.abi.constructor.params.map((p) => p.name)).toEqual(['count']);
      expect(new RunarContract(art, [0n]).getLockingScript().endsWith('00'.repeat(32))).toBe(true);
    });

    it(`${name}: limit, a payer whose script names this outpoint still shares the output`, async () => {
      const utxo = lineUtxo(art, 'fresh');
      const r = await drain(art, utxo, scriptOf(art, [0n], { count: 1n }, utxo), 'line first', false);
      expect(r).toEqual([SHARED, SHARED]);
    });
  }
});

describe('honest: deploy and three chained call()s through the validating MockProvider', () => {
  for (const [name, src] of Object.entries(LINES)) {
    it(name, async () => {
      const provider = new MockProvider();
      const signer = new LocalSigner('11'.repeat(32));
      const address = await signer.getAddress();
      provider.addUtxo(address, {
        txid: 'aa'.repeat(32), outputIndex: 0, satoshis: 1_000_000,
        script: buildP2PKHScript(await signer.getPublicKey()),
      });
      const c = new RunarContract(build(src, 'Line'), [0n]);
      c.connect(provider, signer);
      await c.deploy(provider, signer, { satoshis: 10_000 });
      for (let n = 1n; n <= 3n; n++) {
        const spent = c.getUtxo()!;
        await c.call('step', [], provider, signer, name.includes('addOutput')
          ? { outputs: [{ satoshis: spent.satoshis, state: { count: n } }] } : {});
        expect(c.state.count).toBe(n);
        expect(c.state[FIELD]).toBe(outpointHash(spent));
        expect(c.getUtxo()!.satoshis).toBe(10_000);
      }
    });
  }
});

describe('one contract with a SINGLE addOutput method beside an ALL one', () => {
  const art = build(line(`/** @sighash SINGLE|FORKID */
  public step() { this.addOutput(extractAmount(this.txPreimage), this.count + 1n); }

  public stepAll() { this.addOutput(extractAmount(this.txPreimage), this.count + 1n); }`), 'Line');

  it('the two inputs cannot share one continuation', async () => {
    const u = [1, 2].map((k): UTXO => ({ ...outpoint(k), satoshis: 10_000, script: scriptOf(art, [0n], { count: 0n }) }));
    const inputs: MultiContractCallInput[] = [
      { contract: new RunarContract(art, [0n]), method: 'step', args: [], utxo: u[0]! },
      {
        contract: new RunarContract(art, [0n]), method: 'stepAll', args: [], utxo: u[1]!,
        changePKH: ATTACKER, changeAmount: 9_000n,
      },
    ];
    for (const spent of u) {
      const v = await verdicts(inputs, [
        { satoshis: 10_000, script: scriptOf(art, [0n], { count: 1n }, spent) },
        { satoshis: 9_000, script: p2pkh(ATTACKER) },
      ]);
      expect(v.filter((x) => x === 'ACCEPT')).toHaveLength(1);
    }
  });
});
