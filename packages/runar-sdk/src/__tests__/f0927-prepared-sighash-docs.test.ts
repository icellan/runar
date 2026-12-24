/**
 * F-0927: `PreparedCall.sighash` is NOT always `hash256(preimage)`.
 *
 * `sighash` is the digest an external signer ECDSA-signs for the method's user
 * `Sig` argument(s), and user signatures are ALL|FORKID. A mutate-only stateful
 * method's covenant preimage is built under SIGHASH_SINGLE (0x43) by default
 * (D25), so `prepared.preimage` and `prepared.sighash` then digest different
 * messages and `hash256(prepared.preimage) !== prepared.sighash`. The field doc
 * comments in the TS, Rust and Python SDKs (and the README's last sentence)
 * stated the unconditional equality and told signers to verify by recomputing
 * it from `prepared.preimage`.
 *
 * Proves: (1) executed, for a mutate-only stateful method the covenant
 * preimage carries sighash type 0x43 and `prepared.sighash` differs from
 * `hash256(prepared.preimage)`, while for a method under ALL|FORKID (0x41)
 * they are equal; (2) the three field doc comments and the README no longer
 * state the unconditional equality or advise verifying from the preimage, and
 * say the digest is the ALL|FORKID user-signature digest.
 * Does not prove: that the digest bytes are what OP_CHECKSIG verifies (that is
 * c19-multisig-sighash-digest.test.ts); the Rust and Python SDKs' behaviour
 * (only their doc comments are read, as text).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compile } from 'runar-compiler';
import { RunarContract } from '../contract.js';
import { MockProvider } from '../providers/mock.js';
import { LocalSigner } from '../signers/local.js';
import { Hash, PrivateKey } from '@bsv/sdk';
import type { RunarArtifact } from 'runar-ir-schema';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../../../..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');
const flat = (s: string) => s.replace(/\s*\n\s*(\/\/\/?|\*|#)?\s*/g, ' ');

const KEY = '0000000000000000000000000000000000000000000000000000000000000005';

const OWNER_PK = new PrivateKey(5).toPublicKey().toString();

const MUTATE_ONLY = `import { StatefulSmartContract, assert, checkSig } from 'runar-lang';
import type { PubKey, Sig } from 'runar-lang';

class SingleBump extends StatefulSmartContract {
  readonly owner: PubKey;
  count: bigint;
  constructor(owner: PubKey, count: bigint) { super(owner, count); this.owner = owner; this.count = count; }
  public bump(sig: Sig) {
    assert(checkSig(sig, this.owner));
    this.count = this.count + 1n;
  }
}
`;

const ADD_OUTPUT = `import { StatefulSmartContract, assert, checkSig } from 'runar-lang';
import type { PubKey, Sig } from 'runar-lang';

class AllStep extends StatefulSmartContract {
  readonly owner: PubKey;
  count: bigint;
  constructor(owner: PubKey, count: bigint) { super(owner, count); this.owner = owner; this.count = count; }
  public step(sig: Sig) {
    assert(checkSig(sig, this.owner));
    this.addOutput(1000n, this.count + 1n);
  }
}
`;

async function prepare(source: string, name: string, method: string) {
  const r = compile(source, { fileName: `${name}.runar.ts` });
  if (!r.artifact) throw new Error(r.diagnostics.map((d) => d.message).join('; '));
  const artifact = r.artifact as unknown as RunarArtifact;
  const signer = new LocalSigner(KEY);
  const provider = new MockProvider();
  provider.addUtxo(await signer.getAddress(), {
    txid: 'ab'.repeat(32), outputIndex: 0, satoshis: 5_000_000,
    script: '76a914' + new PrivateKey(5).toPublicKey().toHash('hex') + '88ac',
  });
  const contract = new RunarContract(artifact, [OWNER_PK, 0n]);
  contract.connect(provider, signer);
  await contract.deploy({ satoshis: 1000 });
  return contract.prepareCall(method, [null], { satoshis: 1000 });
}

const hash256 = (hex: string) => Buffer.from(Hash.hash256(Array.from(Buffer.from(hex, 'hex')))).toString('hex');
/** hash256 in BIP-143 byte order is the raw digest; compare both orders to be explicit. */
const sighashTypeLE = (preimageHex: string) => preimageHex.slice(-8);

describe('F-0927: executed relation between prepared.sighash and prepared.preimage', () => {
  it('mutate-only method: preimage is SINGLE (0x43) and sighash != hash256(preimage)', async () => {
    const p = await prepare(MUTATE_ONLY, 'SingleBump', 'bump');
    expect(sighashTypeLE(p.preimage)).toBe('43000000');
    expect(p.sighash).toMatch(/^[0-9a-f]{64}$/);
    expect(p.sighash).not.toBe(hash256(p.preimage));
  }, 120_000);

  it('ALL|FORKID method: preimage is 0x41 and sighash == hash256(preimage)', async () => {
    const p = await prepare(ADD_OUTPUT, 'AllStep', 'step');
    expect(sighashTypeLE(p.preimage)).toBe('41000000');
    expect(p.sighash).toBe(hash256(p.preimage));
  }, 120_000);
});

describe('F-0927: SDK docs do not claim sighash is unconditionally hash256(preimage)', () => {
  const surfaces: Array<[string, () => string]> = [
    ['packages/runar-sdk/src/types.ts', () => {
      const t = read('packages/runar-sdk/src/types.ts');
      const i = t.indexOf('  sighash: string;');
      return flat(t.slice(t.lastIndexOf('/**', i), i));
    }],
    ['packages/runar-rs/src/sdk/types.rs', () => {
      const t = read('packages/runar-rs/src/sdk/types.rs');
      const i = t.indexOf('    pub sighash: String,');
      return flat(t.slice(t.lastIndexOf('\n\n', i), i));
    }],
    ['packages/runar-py/runar/sdk/types.py', () => {
      const t = read('packages/runar-py/runar/sdk/types.py');
      const i = t.indexOf('    sighash: str');
      return flat(t.slice(t.lastIndexOf('# Public --', i), i));
    }],
  ];
  for (const [file, doc] of surfaces) {
    it(`${file}: documents the ALL|FORKID user-signature digest`, () => {
      const d = doc();
      expect(d).toMatch(/ALL\|FORKID/);
      expect(d).toMatch(/not always|may differ|only when/i);
      expect(d).not.toMatch(/(?:—|--) `?hash256\(preimage\)`?,? (?:i\.e\.|=)/);
    });
  }

  it('README does not tell signers to verify sighash by recomputing it from prepared.preimage', () => {
    const readme = flat(read('packages/runar-sdk/README.md'));
    expect(readme).not.toMatch(/hand it `prepared\.preimage` instead/);
    expect(readme).toMatch(/prepared\.preimage[^.]*(?:cannot|not) (?:be used|reproduce)/i);
  });
});
