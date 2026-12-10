/**
 * Generates the RFC 8391 WOTS+ hybrid wallet template: a versioned, compiled,
 * self-describing spec a wallet can use without the Rúnar compiler.
 *
 *   packages/runar-sdk/templates/post-quantum-wots-plus-wallet.json   (for wallets / other SDKs)
 *   packages/runar-sdk/src/templates/wots-plus-wallet-template.ts     (same content, for this SDK)
 *   one byte-identical JSON copy inside each other SDK package (SDK_COPIES)
 *
 * Usage (repo root):
 *   npx tsx packages/runar-sdk/scripts/generate-wots-plus-wallet-template.ts          # write
 *   npx tsx packages/runar-sdk/scripts/generate-wots-plus-wallet-template.ts --check  # fail on drift
 *
 * Both files are DERIVED from the compiler, the same way the sdk-output inputs
 * are (runar-cli compile, then the same field stripping). `--check` is wired
 * into conformance/scripts/check-derived-artifacts.ts. The generator also
 * refuses to write a template whose script is not the conformance golden
 * (conformance/tests/post-quantum-wots-plus/expected-script.hex) or whose slot
 * layout is not the one documented below.
 */
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { computeTemplateHash, resolveSlotLayout } from '../src/slot-layout.js';
import type { RunarArtifact } from 'runar-ir-schema';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, '..', '..', '..');
const SOURCE = 'examples/ts/post-quantum-wots-plus-wallet/PostQuantumWOTSPlusWallet.runar.ts';
const GOLDEN = 'conformance/tests/post-quantum-wots-plus/expected-script.hex';
const JSON_OUT = 'packages/runar-sdk/templates/post-quantum-wots-plus-wallet.json';
const TS_OUT = 'packages/runar-sdk/src/templates/wots-plus-wallet-template.ts';
const CHECK = process.argv.includes('--check');

function compile(): RunarArtifact {
  const tmp = join(__dirname, '.tmp-wots-plus-template');
  rmSync(tmp, { recursive: true, force: true });
  mkdirSync(tmp, { recursive: true });
  try {
    execFileSync(
      process.execPath,
      [...process.execArgv, 'packages/runar-cli/src/bin.ts', 'compile', join(ROOT, SOURCE), '-o', tmp],
      { cwd: ROOT, stdio: 'pipe' },
    );
    const path = join(tmp, 'PostQuantumWOTSPlusWallet.runar.json');
    if (!existsSync(path)) throw new Error(`compiler produced no artifact at ${path}`);
    const a = JSON.parse(readFileSync(path, 'utf-8'));
    for (const k of ['ir', 'anf', 'asm', 'sourceMap', 'buildTimestamp']) delete a[k];
    return a as RunarArtifact;
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}

function build(): object {
  const artifact = compile();
  const golden = readFileSync(join(ROOT, GOLDEN), 'utf-8').trim();
  if (artifact.script !== golden) {
    throw new Error(`compiled script differs from ${GOLDEN}: refusing to write a template that is not the conformance golden`);
  }
  // Placeholder args only shape the layout: both slots are fixed-width, and
  // the template hash excises every slot value.
  const placeholder = ['00'.repeat(20), '00'.repeat(32)];
  const { slots, codeByteLength } = resolveSlotLayout(artifact, placeholder);
  const layout = slots.map((s) => ({
    name: s.name, templateByteOffset: s.templateByteOffset, pushHeaderBytes: s.pushHeaderBytes, valueByteLength: s.valueByteLength,
  }));
  const want = [
    { name: 'ecdsaPubKeyHash', templateByteOffset: 2, pushHeaderBytes: 1, valueByteLength: 20 },
    { name: 'wotsPubKeyHash', templateByteOffset: 9, pushHeaderBytes: 1, valueByteLength: 32 },
  ];
  if (JSON.stringify(layout) !== JSON.stringify(want)) {
    throw new Error(`unexpected slot layout ${JSON.stringify(layout)}: update the template spec deliberately`);
  }
  return {
    format: 'runar-wots-plus-wallet-template/1',
    description:
      'Hybrid ECDSA + RFC 8391 WOTS+ wallet output. ECDSA (SIGHASH_ALL|FORKID) binds the spend to the ' +
      'transaction; a one-time WOTS+ key signs sha256 of that ECDSA signature. The locking script commits to ' +
      'hash160(ECDSA pubkey) and sha256(WOTS+ public key).',
    source: SOURCE,
    lockingScript: {
      template: 'artifact.script (hex), with a 1-byte OP_0 placeholder at each slot',
      templateByteLength: artifact.script.length / 2,
      deployedByteLength: codeByteLength,
      fill: 'Replace the 1-byte OP_0 placeholder at each templateByteOffset with a minimal push of the value ' +
        '(1-byte header 0x14 for 20 bytes, 0x20 for 32 bytes). Slots are listed in ascending offset order; ' +
        'fill from the highest offset down, or shift later offsets by each earlier slot\'s growth.',
      slots: [
        { ...layout[0], type: 'Addr', value: 'hash160(compressed secp256k1 public key)' },
        { ...layout[1], type: 'Sha256', value: 'sha256(104-byte WOTS+ public key)' },
      ],
      templateHash: {
        algorithm: 'hash256-excised-slots',
        value: computeTemplateHash(artifact, placeholder),
        note: 'hash256 of the deployed locking script with every slot value excised (push headers kept). ' +
          'Equal for every output of this template, so it identifies one.',
      },
    },
    unlockingScript: {
      pushes: [
        { arg: 'wotsSig', bytes: 2144, note: 'WOTS+ signature over sha256(ecdsaSig)' },
        { arg: 'wotsPubKey', bytes: 104, note: 'pubSeed(32) || otsAddress(20) || ltreeAddress(20) || leaf(32)' },
        { arg: 'sig', bytes: '71-73', note: 'DER ECDSA signature followed by the sighash byte 0x41' },
        { arg: 'pubKey', bytes: 33, note: 'compressed secp256k1 public key' },
      ],
      order: 'Pushed in this order (wotsSig first); minimal push encoding.',
    },
    wotsPlus: {
      scheme: 'RFC 8391 WOTSP-SHA2_256 (n = 32, w = 16, len = 67), XMSS L-tree leaf',
      signatureBytes: 2144,
      publicKeyBytes: 104,
      addresses: 'otsAddress / ltreeAddress are ADRS words 0..4 (layer, tree hi, tree lo, type, index), big-endian. ' +
        'Use type 0 for the OTS address and type 1 for the L-tree address with the same leaf index; the script ' +
        'does not check the type words.',
      secretExpansion: 'xmss-reference / NIST SP 800-208: chain i starts at SHA-256(toByte(4,32) || skSeed || pubSeed || ADRS[chain=i])',
    },
    signing: {
      sighashType: '0x41 (SIGHASH_ALL | SIGHASH_FORKID)',
      steps: [
        'Build the spending transaction with the template output as an input.',
        'ECDSA-sign the input with SIGHASH_ALL|FORKID; ecdsaSig = DER || 0x41.',
        'digest = sha256(ecdsaSig).',
        'wotsSig = WOTS+ signature of digest with the key at wotsPubKey.',
        'Unlocking script = push(wotsSig) push(wotsPubKey) push(ecdsaSig) push(pubKey).',
      ],
      oneTimeKeys: 'Each WOTS+ key signs exactly one digest, ever. A second signature under the same key, ' +
        'for ANY different digest (a fee bump, a changed output, a non-deterministic ECDSA re-sign), weakens ' +
        'the key. Use one key per output and track used indices; the template does not enforce it.',
    },
    artifact,
  };
}

const spec = build();
const json = JSON.stringify(spec, null, 2) + '\n';
const ts =
  '// GENERATED by packages/runar-sdk/scripts/generate-wots-plus-wallet-template.ts. Do not edit:\n' +
  '// run the generator. Same content as packages/runar-sdk/templates/post-quantum-wots-plus-wallet.json.\n' +
  `export const WOTS_PLUS_WALLET_TEMPLATE = ${JSON.stringify(spec, null, 2)} as const;\n`;

// Byte-identical copies inside each other SDK package, where that SDK embeds
// or loads it (a published package cannot read packages/runar-sdk/).
const SDK_COPIES = [
  'packages/runar-go/templates/post-quantum-wots-plus-wallet.json',
  'packages/runar-rs/templates/post-quantum-wots-plus-wallet.json',
  'packages/runar-py/runar/templates/post-quantum-wots-plus-wallet.json',
  'packages/runar-zig/src/templates/post-quantum-wots-plus-wallet.json',
  'packages/runar-rb/lib/runar/templates/post-quantum-wots-plus-wallet.json',
  'packages/runar-java/src/main/resources/runar/lang/sdk/templates/post-quantum-wots-plus-wallet.json',
];
const outputs: [string, string][] = [[JSON_OUT, json], [TS_OUT, ts], ...SDK_COPIES.map((p): [string, string] => [p, json])];
if (CHECK) {
  const drifted = outputs.filter(([p, c]) => !existsSync(join(ROOT, p)) || readFileSync(join(ROOT, p), 'utf-8') !== c);
  if (drifted.length) {
    console.error(`wots-plus wallet template drifted: ${drifted.map(([p]) => p).join(', ')}`);
    console.error('Run: npx tsx packages/runar-sdk/scripts/generate-wots-plus-wallet-template.ts');
    process.exit(1);
  }
  console.log('✓ wots-plus wallet template matches the current compiler.');
} else {
  for (const [p, c] of outputs) {
    mkdirSync(dirname(join(ROOT, p)), { recursive: true });
    writeFileSync(join(ROOT, p), c);
    console.log(`wrote ${p}`);
  }
}
