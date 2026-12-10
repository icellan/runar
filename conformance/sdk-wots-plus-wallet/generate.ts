/**
 * Cross-SDK fixture for the WOTS+ hybrid wallet helper (fixture.json).
 *
 * Every SDK's helper must reproduce, byte for byte, what is recorded here:
 * the WOTS+ key (addresses, 104-byte public key, its sha256), the deployed
 * locking script, and, for a given ECDSA signature, the WOTS+ signature over
 * sha256(ecdsaSig) and the unlocking script push(wotsSig) push(wotsPubKey)
 * push(ecdsaSig) push(ecdsaPubKey).
 *
 * Case `spend` is a REAL spend: deployed and spent with the TypeScript helper
 * through MockProvider, which executes it on @bsv/sdk's Spend. Its spending
 * transaction and prevout are recorded, so fixture.test.ts re-executes it
 * independently, and its WOTS+ signature is re-verified with runar-testing's
 * separate (node:crypto) implementation. The other cases reuse that ECDSA
 * signature to cover other key indices, layers and trees.
 *
 * Usage (repo root):
 *   npx tsx conformance/sdk-wots-plus-wallet/generate.ts           # write
 *   npx tsx conformance/sdk-wots-plus-wallet/generate.ts --check   # fail on drift
 */
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { Transaction } from '@bsv/sdk';
import { MockProvider } from '../../packages/runar-sdk/src/providers/mock.js';
import { LocalSigner } from '../../packages/runar-sdk/src/signers/local.js';
import { buildP2PKHScript } from '../../packages/runar-sdk/src/script-utils.js';
import {
  wotsPlusWalletKey,
  wotsPlusWalletContract,
  spendWotsPlusWallet,
  type WotsPlusWalletKey,
} from '../../packages/runar-sdk/src/wots-plus-wallet.js';
import { wotsPlusSignBytes } from '../../packages/runar-lang/src/runtime/wots-plus.js';

const OUT = join(dirname(fileURLToPath(import.meta.url)), 'fixture.json');
const ECDSA_KEY = '0000000000000000000000000000000000000000000000000000000000000009';
const SK = '42'.repeat(32);
const PS = '13'.repeat(32);

const sha256 = (hex: string): string => createHash('sha256').update(Buffer.from(hex, 'hex')).digest('hex');
const hash160 = (hex: string): string =>
  createHash('ripemd160').update(createHash('sha256').update(Buffer.from(hex, 'hex')).digest()).digest('hex');
const bytes = (hex: string): number[] => Array.from(Buffer.from(hex, 'hex'));
const hex = (b: number[]): string => Buffer.from(b).toString('hex');

/** Minimal push, as every SDK's unlocking-script builder encodes a ByteString. */
function push(h: string): string {
  const n = h.length / 2;
  if (n <= 75) return n.toString(16).padStart(2, '0') + h;
  if (n <= 255) return '4c' + n.toString(16).padStart(2, '0') + h;
  return '4d' + (n & 255).toString(16).padStart(2, '0') + (n >> 8).toString(16).padStart(2, '0') + h;
}

/** Split a push-only script into its data pushes. */
function pushes(script: string): string[] {
  const out: string[] = [];
  for (let i = 0; i < script.length;) {
    const op = parseInt(script.slice(i, i + 2), 16);
    i += 2;
    let n: number;
    if (op >= 1 && op <= 75) n = op;
    else if (op === 0x4c) { n = parseInt(script.slice(i, i + 2), 16); i += 2; }
    else if (op === 0x4d) { n = parseInt(script.slice(i + 2, i + 4) + script.slice(i, i + 2), 16); i += 4; }
    else throw new Error(`unexpected opcode 0x${op.toString(16)} in unlocking script`);
    out.push(script.slice(i, i + n * 2));
    i += n * 2;
  }
  return out;
}

function keyCase(key: WotsPlusWalletKey, opts: { layer?: number; tree?: string }, ecdsaPubKeyHash: string, ecdsaSig: string, ecdsaPubKey: string) {
  const wotsSig = hex(wotsPlusSignBytes(bytes(sha256(ecdsaSig)), bytes(key.skSeed), bytes(key.pubSeed), bytes(key.otsAddress)));
  return {
    input: { skSeed: key.skSeed, pubSeed: key.pubSeed, index: key.index, layer: opts.layer ?? 0, tree: opts.tree ?? '0', ecdsaPubKeyHash, ecdsaSig, ecdsaPubKey },
    expected: {
      otsAddress: key.otsAddress,
      ltreeAddress: key.ltreeAddress,
      publicKey: key.publicKey,
      publicKeyHash: key.publicKeyHash,
      // sha256 of the deployed locking script (the full script is spendTx.prevout.script).
      lockingScriptSha256: sha256(wotsPlusWalletContract(ecdsaPubKeyHash, key).getLockingScript()),
      digest: sha256(ecdsaSig),
      wotsSig,
      unlockingScript: push(wotsSig) + push(key.publicKey) + push(ecdsaSig) + push(ecdsaPubKey),
    },
  };
}

async function build(): Promise<object> {
  const signer = new LocalSigner(ECDSA_KEY);
  const ecdsaPubKey = await signer.getPublicKey();
  const pkh = hash160(ecdsaPubKey);
  const provider = new MockProvider('testnet');
  provider.addUtxo(await signer.getAddress(), {
    txid: '22'.repeat(32), outputIndex: 0, satoshis: 1_000_000, script: buildP2PKHScript(ecdsaPubKey),
  });
  const key = wotsPlusWalletKey({ skSeed: SK, pubSeed: PS, index: 3 });
  const wallet = wotsPlusWalletContract(pkh, key);
  wallet.connect(provider, signer);
  await wallet.deploy(provider, signer, { satoshis: 50_000 });
  const prevout = { script: wallet.getLockingScript(), satoshis: 50_000 };
  await spendWotsPlusWallet(wallet, key, signer);
  const txs = provider.getBroadcastedTxs();
  const spendTx = txs[txs.length - 1]!;
  const unlocking = Transaction.fromHex(spendTx).inputs[0]!.unlockingScript!.toHex();
  const [, , ecdsaSig] = pushes(unlocking) as [string, string, string, string];

  const spend = keyCase(key, {}, pkh, ecdsaSig, ecdsaPubKey);
  if (spend.expected.unlockingScript !== unlocking) {
    throw new Error('the recomputed unlocking script differs from the one the helper broadcast');
  }
  const others: [string, number, { layer?: number; tree?: bigint }][] = [
    ['index-0', 0, {}],
    ['index-max', 0xffffffff, {}],
    ['multi-tree', 1023, { layer: 2, tree: 0x0a0b0c0d0e0f1011n }],
  ];
  return {
    format: 'runar-sdk-wots-plus-wallet-fixture/1',
    description: 'Every SDK\'s WOTS+ wallet helper must reproduce each case byte for byte. See generate.ts.',
    template: 'packages/runar-sdk/templates/post-quantum-wots-plus-wallet.json',
    cases: [
      { name: 'spend', ...spend, spendTx: { hex: spendTx, inputIndex: 0, prevout } },
      ...others.map(([name, index, o]) => ({
        name,
        ...keyCase(wotsPlusWalletKey({ skSeed: SK, pubSeed: PS, index, ...o }),
          { layer: o.layer, tree: o.tree?.toString() }, pkh, ecdsaSig, ecdsaPubKey),
      })),
    ],
  };
}

const json = JSON.stringify(await build(), null, 2) + '\n';
if (process.argv.includes('--check')) {
  if (!existsSync(OUT) || readFileSync(OUT, 'utf-8') !== json) {
    console.error('conformance/sdk-wots-plus-wallet/fixture.json drifted. Run: npx tsx conformance/sdk-wots-plus-wallet/generate.ts');
    process.exit(1);
  }
  console.log('✓ sdk-wots-plus-wallet fixture matches the TypeScript helper.');
} else {
  writeFileSync(OUT, json);
  console.log(`wrote ${OUT}`);
}
