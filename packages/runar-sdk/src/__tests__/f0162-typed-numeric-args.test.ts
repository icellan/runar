/**
 * F-0162 (CL-BUG-019 / sdk-b-003 / crypto-070): a constructor or method arg
 * for a numeric (bigint / int / RabinSig / RabinPubKey) or boolean param must
 * be a native number / boolean. `encodeArg` dispatches on the runtime value
 * and treats every string as hex, so the decimal string "800001" for a
 * `deadline` was baked as the push 03 80 00 01 (script number 65664) instead
 * of 03 01 35 0c (800001), a decimal Rabin modulus string became raw bytes,
 * and null became the text "null". Deploy succeeded and the wrong constant
 * was permanent.
 *
 * Proves: the RunarContract constructor and call() refuse a string, null,
 * undefined, an object or a non-integral number for those params (scalar and
 * FixedArray leaf), naming the param; native values still encode to the same
 * bytes (800001n / 800001 -> 0301350c, true -> 51); fromUtxo still restores.
 * Does NOT prove: ByteString-family method-arg hex validation (out of scope),
 * bool/int cross-typing (byte-identical, left alone), or on-chain execution.
 */
import { describe, it, expect } from 'vitest';
import { RunarContract } from '../contract.js';
import { InvalidConstructorArgError } from '../errors.js';
import { MockProvider } from '../providers/mock.js';
import { LocalSigner } from '../signers/local.js';
import { buildP2PKHScript } from '../script-utils.js';
import type { RunarArtifact } from 'runar-ir-schema';

const PRIV_KEY = '0000000000000000000000000000000000000000000000000000000000000001';
const PK = '02' + '11'.repeat(32);

/** Price(deadline: <type>, owner: PubKey); unlock(x: <methodType>). */
function priceArtifact(type = 'bigint', methodType = 'bigint'): RunarArtifact {
  return {
    version: 'runar-v0.1.0',
    compilerVersion: '0.1.0',
    contractName: 'Price',
    asm: '',
    buildTimestamp: '2026-03-02T00:00:00.000Z',
    // OP_0 OP_0 (placeholders) OP_2DROP OP_DROP OP_TRUE: the unlock arg is dropped.
    script: '00006d7551',
    abi: {
      constructor: { params: [{ name: 'deadline', type }, { name: 'owner', type: 'PubKey' }] },
      methods: [{ name: 'unlock', params: [{ name: 'x', type: methodType }], isPublic: true }],
    },
    constructorSlots: [
      { paramIndex: 0, byteOffset: 0 },
      { paramIndex: 1, byteOffset: 1 },
    ],
  } as RunarArtifact;
}

function fixedArrayArtifact(): RunarArtifact {
  return {
    version: 'runar-v0.1.0',
    compilerVersion: '0.1.0',
    contractName: 'Fa',
    asm: '',
    buildTimestamp: '2026-03-02T00:00:00.000Z',
    script: '00006d51',
    abi: {
      constructor: {
        params: [{
          name: 'xs', type: 'FixedArray<bigint, 2>',
          fixedArray: { elementType: 'bigint', length: 2, syntheticNames: ['xs__0', 'xs__1'] },
        }],
      },
      methods: [{ name: 'unlock', params: [], isPublic: true }],
    },
    constructorSlots: [
      { paramIndex: 0, byteOffset: 0 },
      { paramIndex: 1, byteOffset: 1 },
    ],
  } as unknown as RunarArtifact;
}

describe('F-0162 constructor: numeric / boolean params take native values only', () => {
  it('the item assertion: "800001" never bakes 03 80 00 01', () => {
    let script: string | undefined;
    try {
      script = new RunarContract(priceArtifact(), ['800001', PK]).getLockingScript();
    } catch (e) {
      expect(e).toBeInstanceOf(InvalidConstructorArgError);
      expect((e as Error).message).toMatch(
        /constructor arg 'deadline' \(bigint\) of Price must be an integer/,
      );
    }
    if (script !== undefined) {
      expect(script.startsWith('0301350c')).toBe(true);
      expect(script).not.toContain('03800001');
    }
    expect(script).toBeUndefined();
  });

  for (const type of ['bigint', 'RabinPubKey', 'RabinSig']) {
    for (const [label, arg] of [
      ['decimal string', '800001'],
      ['hex string', '0c3501'],
      ['"0n"-suffixed string', '800001n'],
      ['null', null],
      ['undefined', undefined],
      ['non-integral number', 1.5],
      ['object', { v: 1n }],
      ['Uint8Array', new Uint8Array([1])],
    ] as const) {
      it(`refuses a ${label} for a ${type} param`, () => {
        expect(() => new RunarContract(priceArtifact(type), [arg, PK])).toThrow(InvalidConstructorArgError);
        expect(() => new RunarContract(priceArtifact(type), [arg, PK])).toThrow(
          new RegExp(`constructor arg 'deadline' \\(${type}\\) of Price must be an integer`),
        );
      });
    }
  }

  for (const [label, arg] of [['string "true"', 'true'], ['hex string "01"', '01'], ['null', null]] as const) {
    it(`refuses a ${label} for a boolean param`, () => {
      expect(() => new RunarContract(priceArtifact('boolean'), [arg, PK])).toThrow(
        /constructor arg 'deadline' \(boolean\) of Price must be a boolean/,
      );
    });
  }

  it('refuses a string leaf of a FixedArray<bigint, 2>', () => {
    expect(() => new RunarContract(fixedArrayArtifact(), [[1n, '2']])).toThrow(
      /constructor arg 'xs' \(FixedArray<bigint, 2>\) of Fa must be an integer/,
    );
  });

  it('native values encode exactly as before', () => {
    expect(new RunarContract(priceArtifact(), [800001n, PK]).getLockingScript())
      .toBe('0301350c' + '21' + PK + '6d7551');
    expect(new RunarContract(priceArtifact(), [800001, PK]).getLockingScript())
      .toBe('0301350c' + '21' + PK + '6d7551');
    expect(new RunarContract(priceArtifact('RabinPubKey'), [800001n, PK]).getLockingScript())
      .toBe('0301350c' + '21' + PK + '6d7551');
    expect(new RunarContract(priceArtifact('boolean'), [true, PK]).getLockingScript())
      .toBe('51' + '21' + PK + '6d7551');
    expect(() => new RunarContract(fixedArrayArtifact(), [[1n, 2n]])).not.toThrow();
  });

  it('fromUtxo still restores a deployed native-arg contract', () => {
    const script = new RunarContract(priceArtifact('RabinPubKey'), [800001n, PK]).getLockingScript();
    const restored = RunarContract.fromUtxo(priceArtifact('RabinPubKey'), {
      txid: 'bb'.repeat(32), outputIndex: 0, satoshis: 1000, script,
    });
    expect(restored.getLockingScript()).toBe(script);
  });
});

describe('F-0162 call(): numeric / boolean method args take native values only', () => {
  async function deployed(methodType: string) {
    const signer = new LocalSigner(PRIV_KEY);
    const provider = new MockProvider('testnet');
    provider.addUtxo(await signer.getAddress(), {
      txid: 'aa'.repeat(32), outputIndex: 0, satoshis: 100_000,
      script: buildP2PKHScript(await signer.getPublicKey()),
    });
    const c = new RunarContract(priceArtifact('bigint', methodType), [800001n, PK]);
    await c.deploy(provider, signer, { satoshis: 50_000 });
    return { c, provider, signer };
  }

  for (const [label, arg] of [
    ['decimal string', '1000'],
    ['null', null],
    ['undefined', undefined],
  ] as const) {
    it(`refuses a ${label} for a bigint method arg`, async () => {
      const { c, provider, signer } = await deployed('bigint');
      await expect(c.call('unlock', [arg], provider, signer)).rejects.toThrow(
        /method 'unlock' arg 'x' \(bigint\) must be an integer/,
      );
    });
  }

  it('refuses a string for a boolean method arg', async () => {
    const { c, provider, signer } = await deployed('boolean');
    await expect(c.call('unlock', ['01'], provider, signer)).rejects.toThrow(
      /method 'unlock' arg 'x' \(boolean\) must be a boolean/,
    );
  });

  it('a native bigint method arg still calls', async () => {
    const { c, provider, signer } = await deployed('bigint');
    await c.call('unlock', [1000n], provider, signer);
    expect(provider.getBroadcastedTxs()).toHaveLength(2);
  });
});

// F-0162 residual: a null for a non-numeric param (here an Addr) in a merge's
// per-input args (`additionalContractInputArgs`) was not auto-resolved and
// reached encodeArg's String(value) fallback as the text "null". The MergeCounter
// vector's `increment` ABI gets one extra user param, `note: Addr`; the refusal
// fires while the per-input args are resolved, before anything is signed.
describe('F-0162 additionalContractInputArgs: null for a non-auto param is refused', () => {
  it('refuses a null Addr in the per-input args', async () => {
    const { readFileSync } = await import('node:fs');
    const { dirname, join } = await import('node:path');
    const { fileURLToPath } = await import('node:url');
    const here = dirname(fileURLToPath(import.meta.url));
    const v = JSON.parse(readFileSync(
      join(here, '..', '..', '..', '..', 'conformance', 'sdk-call', 'stateful-merge-prepared.json'), 'utf8'));
    const m = v.artifact.abi.methods.find((x: { name: string }) => x.name === 'increment');
    m.params.splice(1, 0, { name: 'note', type: 'Addr' });
    const signer = new LocalSigner(v.privKeyHex);
    const provider = new MockProvider('testnet');
    provider.addUtxo(await signer.getAddress(), v.fundingUtxo);
    const c = RunarContract.fromUtxo(v.artifact, v.contractUtxo);
    c.connect(provider, signer);
    await expect(c.call('increment', [null, '11'.repeat(20)], {
      additionalContractInputs: [v.extraContractUtxo],
      newState: { count: 1n },
      additionalContractInputArgs: [[null, null]],
    })).rejects.toThrow(/additionalContractInputArgs method 'increment' arg 'note' \(Addr\) must not be null/);
  });
});

// F-0162 review R1: an integer that reached the SDK as a JS number above
// 2^53 (e.g. a Rabin modulus read with JSON.parse) is no longer the number the
// caller meant; `Number.isInteger` accepted it and the slot baked
// `21 0000…0010` instead of `21 950b36f0…10`. Only safe integers may arrive
// as a `number`; anything larger must be a bigint.
describe('F-0162 R1: a number above 2^53 is refused for a numeric param', () => {
  const MODULUS = '1852673427797059126777135760139020137744618460251467317973768694675137031965589';

  it('refuses a JSON-parsed Rabin modulus (constructor)', () => {
    const n = JSON.parse(`[${MODULUS}]`)[0];
    expect(typeof n).toBe('number');
    expect(() => new RunarContract(priceArtifact('RabinPubKey'), [n, PK])).toThrow(
      /constructor arg 'deadline' \(RabinPubKey\) of Price must be an integer/,
    );
  });

  it('refuses 2^53 itself and accepts 2^53 - 1 (the safe-integer bound)', () => {
    expect(() => new RunarContract(priceArtifact(), [2 ** 53, PK])).toThrow(/must be an integer/);
    const s = new RunarContract(priceArtifact(), [2 ** 53 - 1, PK]).getLockingScript();
    expect(s).toBe(new RunarContract(priceArtifact(), [BigInt(2 ** 53 - 1), PK]).getLockingScript());
  });

  it('the bigint form of the same modulus still bakes the right push', () => {
    const s = new RunarContract(priceArtifact('RabinPubKey'), [BigInt(MODULUS), PK]).getLockingScript();
    expect(s.startsWith('21950b36f00000000000000000000000002863620200000000000000000000000010')).toBe(true);
  });
});

// F-0162 review: the numeric gate on the additional-input path, and on the
// low-level `assembleMultiContractCall` path, each with a refusal test.
describe('F-0162: numeric gate on additionalContractInputArgs and assembleMultiContractCall', () => {
  async function mergeVector() {
    const { readFileSync } = await import('node:fs');
    const { dirname, join } = await import('node:path');
    const { fileURLToPath } = await import('node:url');
    const here = dirname(fileURLToPath(import.meta.url));
    const v = JSON.parse(readFileSync(
      join(here, '..', '..', '..', '..', 'conformance', 'sdk-call', 'stateful-merge-prepared.json'), 'utf8'));
    const m = v.artifact.abi.methods.find((x: { name: string }) => x.name === 'increment');
    m.params.splice(1, 0, { name: 'step', type: 'bigint' });
    return v;
  }

  it('refuses a decimal string for a bigint in the per-input args', async () => {
    const v = await mergeVector();
    const signer = new LocalSigner(v.privKeyHex);
    const provider = new MockProvider('testnet');
    provider.addUtxo(await signer.getAddress(), v.fundingUtxo);
    const c = RunarContract.fromUtxo(v.artifact, v.contractUtxo);
    c.connect(provider, signer);
    await expect(c.call('increment', [null, 1n], {
      additionalContractInputs: [v.extraContractUtxo],
      newState: { count: 1n },
      additionalContractInputArgs: [[null, '1']],
    })).rejects.toThrow(/additionalContractInputArgs method 'increment' arg 'step' \(bigint\) must be an integer/);
  });

  it('assembleMultiContractCall refuses a decimal string for a bigint arg', async () => {
    const { assembleMultiContractCall } = await import('../multi-contract.js');
    const v = await mergeVector();
    const c = RunarContract.fromUtxo(v.artifact, v.contractUtxo);
    await expect(assembleMultiContractCall(
      [{ contract: c, method: 'increment', args: [null, '1'], utxo: v.contractUtxo, changePKH: '11'.repeat(20) }],
      [{ satoshis: 1, script: '51' }],
    )).rejects.toThrow(/method 'increment' arg 'step' \(bigint\) must be an integer/);
  });
});
