/**
 * F-0451, TypeScript side: private keys outside [1, n-1], token discovery
 * without constructor slots, artifact names in generated source (all five
 * target languages) and null arguments.
 */

import { describe, it, expect } from 'vitest';
import ts from 'typescript';
import { PrivateKey } from '@bsv/sdk';
import type { RunarArtifact } from 'runar-ir-schema';
import { LocalSigner } from '../signers/local.js';
import { TokenWallet } from '../tokens.js';
import { MockProvider } from '../providers/mock.js';
import { encodeArg } from '../contract.js';
import type { Signer } from '../signers/signer.js';
import {
  generateGo, generatePython, generateRust, generateTypescript, generateTypescriptFromTemplate, generateZig,
} from '../codegen/index.js';

const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const hex = (n: bigint) => n.toString(16).padStart(64, '0');

describe('F-0451: LocalSigner key range', () => {
  it.each([0n, N, N + 1n, 2n ** 256n - 1n])('refuses %s', (key) => {
    expect(() => new LocalSigner(hex(key))).toThrow(/\[1, n-1\]/);
  });
  it('refuses an out-of-range key given as WIF', () => {
    const wif = new PrivateKey(1).toWif();
    expect(new LocalSigner(wif).getPrivateKeyHex()).toBe(hex(1n));
    // Base58Check of 0x80 || 32 zero bytes || 0x01.
    expect(() => new LocalSigner('KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73Nd2Mcv1')).toThrow(/\[1, n-1\]/);
  });
  it.each([1n, N - 1n])('takes %s', async (key) => {
    expect(await new LocalSigner(hex(key)).getPublicKey()).toMatch(/^0[23]79be667e/);
  });
});

describe('F-0451: TokenWallet.getUtxos without constructor slots', () => {
  const signer = { getAddress: async () => 'addr' } as unknown as Signer;
  it.each([
    // codeSepIndex 1 is baked as OP_1 over the OP_0 placeholder.
    ['codeSepIndex', { script: '76a900ac', codeSepIndexSlots: [{ byteOffset: 2, codeSepIndex: 1 }] }, '76a951ac'],
    // The deployed code part is 8 bytes long.
    ['codePartLen', { script: '76a90400000000ac', codePartLenSlots: [{ byteOffset: 3 }] }, '76a90408000000ac'],
  ])('finds an instance with only a %s slot', async (_name, fields, deployed) => {
    const artifact = {
      contractName: 'Token', stateFields: [{ name: 'balance', type: 'bigint', index: 0 }], ...fields,
    } as unknown as RunarArtifact;
    const discover = async (code: string) => {
      const provider = new MockProvider();
      provider.addUtxo('addr', { txid: 'aa'.repeat(32), outputIndex: 0, satoshis: 1000, script: `${code}6a0100` });
      return (await new TokenWallet(artifact, provider, signer).getUtxos()).length;
    };
    expect(await discover(deployed)).toBe(1);
    expect(await discover(`${deployed.slice(0, -2)}ad`)).toBe(0);
  });
});

it('F-0451: encodeArg refuses null and undefined', () => {
  expect(() => encodeArg(null)).toThrow(/no script encoding/);
  expect(() => encodeArg(undefined)).toThrow(/no script encoding/);
});

interface Names { contract?: string; ctor?: string[]; methods?: Array<[string, string[]]>; state?: string }

function artifact({ contract = 'Vault', ctor = ['owner'], methods = [['spend', ['amount']]], state }: Names): RunarArtifact {
  // 'sig' and 'Sig:<name>' are Sig params.
  const params = (names: string[]) => names.map((name) => ({
    name: name.replace(/^Sig:/, ''), type: name === 'sig' || name.startsWith('Sig:') ? 'Sig' : 'bigint',
  }));
  return {
    contractName: contract,
    abi: {
      constructor: { params: params(ctor) },
      methods: methods.map(([name, ps]) => ({ name, params: params(ps), isPublic: true })),
    },
    stateFields: state === undefined ? [] : [{ name: state, type: 'bigint', index: 0 }],
  } as unknown as RunarArtifact;
}

describe('F-0451: generated source', () => {
  const generators = { generateGo, generatePython, generateRust, generateTypescript, generateTypescriptFromTemplate, generateZig };
  const hostile = ['X {}\nevil();\nclass Y', "a'); evil('", 'a b', '', 'a\n', '1a'];

  it.each(Object.entries(generators))('%s refuses a name that is not an identifier', (_name, generate) => {
    for (const bad of hostile) {
      for (const names of [{ contract: bad }, { ctor: [bad] }, { methods: [[bad, []]] }, { methods: [['spend', [bad]]] }, { state: bad }] as Names[]) {
        expect(() => generate(artifact(names)), JSON.stringify(names)).toThrow(/not an identifier/);
      }
    }
    expect(generate(artifact({ methods: [['spend', ['_x1']]] }))).toContain('Vault');
  });

  // The same list as packages/runar-py/tests/test_f0451_input_validation.py.
  it.each<Names>([
    { ctor: ['from'] },
    { ctor: ['artifact'] },
    { ctor: ['self'] },
    { ctor: ['ownerKey', 'owner_key'] },
    { methods: [['import', []]] },
    { methods: [['fromTxid', []]] },
    { methods: [['connect', []], ['callConnect', []]] },
    { methods: [['spend', ['sig']], ['prepareSpend', []]] },
    { methods: [['spend', ['from']]] },
    { methods: [['spend', ['provider']]] },
    { methods: [['spend', ['signer']]] },
    { methods: [['spend', ['outputs']]] },
    { methods: [['spend', ['callOpts']]] },
    // finalize_<method>(self, prepared, <Sig params>, provider)
    { methods: [['spend', ['Sig:prepared']]] },
    { methods: [['spend', ['Sig:provider']]] },
    { methods: [['spend', ['Sig:self']]] },
    { methods: [['spend', ['Sig:from']]] },
    { methods: [['spend', ['Sig:mySig', 'Sig:my_sig']]] },
  ])('generatePython refuses %j', (names) => {
    expect(() => generatePython(artifact(names))).toThrow(/Python keyword|collides/);
  });
  it('generatePython still takes ordinary names', () => {
    expect(generatePython(artifact({ methods: [['connect', []], ['spend', ['sig', 'fromKey', 'options', '_x1']]] })))
      .toContain('def call_connect(');
  });
  // Loaded and called in packages/runar-py/tests/test_f0451_input_validation.py.
  it.each(['sig,prepared', 'Sig:signer,x', 'Sig:options,x', 'Sig:outputs,x', 'Sig:callOpts,x'])(
    'generatePython takes the params %s', (names) => {
      expect(generatePython(artifact({ methods: [['spend', names.split(',')]] }))).toContain('def finalize_spend(');
    },
  );

  // `$` is an identifier character in Rúnar (spec/grammar.md) and TypeScript.
  const wrappable = ['', '$'].flatMap((d) => ['count', undefined].map((state) => ({
    d,
    names: { contract: `${d}Vault`, ctor: [`${d}owner`], methods: [[`${d}spend`, [`Sig:${d}sig`, `${d}x`, `a${d}`]]], state } as Names,
  })));

  it.each(Object.entries({ generateTypescript, generateTypescriptFromTemplate }))('%s writes a working wrapper', async (_name, generate) => {
    for (const { d, names } of wrappable) {
      const { outputText, diagnostics } = ts.transpileModule(generate(artifact(names)), {
        reportDiagnostics: true, compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
      });
      expect(diagnostics).toEqual([]);
      class RunarContract {
        constructor(_artifact: unknown, readonly args: unknown[]) {}
        call(...args: unknown[]) { return ['call', ...args]; }
        finalizeCall(...args: unknown[]) { return ['finalizeCall', ...args]; }
      }
      const exports: Record<string, any> = {};
      new Function('exports', 'require', outputText)(exports, () => ({ RunarContract, buildP2PKHScript: () => '' }));
      const w = new exports[`${d}VaultContract`]({}, { [`${d}owner`]: 7n });
      expect(w.contract.args).toEqual([7n]);
      expect((await w[`${d}spend`](1n, 2n, [])).slice(0, 3)).toEqual(['call', `${d}spend`, [null, 1n, 2n]]);
      expect(await w[d ? 'finalize$spend' : 'finalizeSpend']('p', 'aa')).toEqual(['finalizeCall', 'p', { 0: 'aa' }]);
    }
  });

  it.each(Object.entries({ generateGo, generatePython, generateRust, generateZig }))('%s refuses $, which its output cannot carry', (_name, generate) => {
    for (const names of [{ contract: '$A' }, { ctor: ['$a'] }, { methods: [['$a', []]] }, { methods: [['spend', ['$a']]] }, { state: '$a' }] as Names[]) {
      expect(() => generate(artifact(names)), JSON.stringify(names)).toThrow(/not an identifier/);
    }
  });
});
