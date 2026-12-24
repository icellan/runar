/**
 * F-0141 (AG-BUG-044) — `buildCodeScript` skipped the N-051
 * `patchCodePartLenSlots` step whenever `constructorSlots` AND
 * `codeSepIndexSlots` were both empty, so an artifact whose ONLY template
 * slots are `codePartLenSlots` deployed with the template's placeholder
 * length still in its `SIZE(_codePart)` pin. Every honest spend of such an
 * output fails `OP_NUMEQUAL OP_VERIFY`: the funds are stuck.
 *
 * Reachability: none of the seven compilers emits this shape today. A
 * parameterless stateful contract gets an EXACT pin (the template length is
 * the deployed length) and a `codeSepIndexSlots` entry, and `codePartLenSlots`
 * only appear next to a variable-width constructor slot. So the shape comes
 * from a hand-built, edited or future artifact, and the defect is latent.
 * The Java SDK (`ContractScript.buildCodeScript`) always patches; it is the
 * reference these assertions use.
 *
 * Fixtures:
 *  - TINY: a 9-byte script that is nothing but the pin
 *    `OP_DUP 04 <00000000> OP_BIN2NUM OP_NUMEQUAL OP_VERIFY`, with one
 *    `codePartLenSlots` entry at byte 2. The patched value is the script's
 *    own length, 9. The expected hex is the Java SDK's output for the same
 *    artifact, and the Go, Rust, Python, Zig, Ruby and runar-testing tests
 *    assert the same literal.
 *  - DERIVED: a real compiled parameterless stateful contract (NoParamLog),
 *    rewritten so the compiler's codeSep slot is pre-baked (OP_0 -> OP_1,
 *    exactly what the SDK would splice) and the exact pin's 4 length bytes
 *    become a deploy-time slot holding 00000000. Patched correctly, the
 *    deployed script is byte-identical to what the SDK deploys from the
 *    UNMODIFIED compiled artifact, which is the independent oracle here.
 *
 * What this proves: the SDK patches a codePartLenSlots-only artifact, and the
 * result is a script the real @bsv/sdk interpreter accepts on spend (MockProvider
 * validates every broadcast by default).
 * What it does not prove: anything about the compilers (they are not changed),
 * or the Python `_prepare_terminal` / Rust `prepare_call_inner` terminal-unlock
 * siblings (F-0142 / F-0143), which are separate items.
 */
import { describe, it, expect } from 'vitest';
import { compile } from 'runar-compiler';
import { Transaction } from '@bsv/sdk';
import type { RunarArtifact } from 'runar-ir-schema';
import { RunarContract } from '../contract.js';
import { MockProvider } from '../providers/mock.js';
import { LocalSigner } from '../signers/local.js';
import { buildP2PKHScript } from '../script-utils.js';

/** Java SDK output for TINY_ARTIFACT (shared literal across all tiers' tests). */
const TINY_EXPECTED = '760409000000819c69';

const TINY_ARTIFACT: RunarArtifact = {
  version: 'runar-v1.0.0-rc.1',
  compilerVersion: '1.0.0-rc.1',
  contractName: 'CodePartLenOnly',
  abi: { constructor: { params: [] }, methods: [] },
  script: '760400000000819c69',
  asm: '',
  buildTimestamp: '2026-12-05T00:00:00.000Z',
  codePartLenSlots: [{ byteOffset: 2 }],
};

const NO_PARAM_LOG = `
import { StatefulSmartContract, assert } from 'runar-lang';
import type { ByteString } from 'runar-lang';

class NoParamLog extends StatefulSmartContract {
  log: ByteString = '';

  constructor() {
    super();
  }

  public append(entry: ByteString) {
    this.log = this.log + entry;
    assert(true);
  }
}
`;

const PIN_RE = /7604([0-9a-f]{8})819c69/g;

function compileNoParamLog(): RunarArtifact {
  const r = compile(NO_PARAM_LOG, { fileName: 'NoParamLog.runar.ts' });
  if (!r.artifact) throw new Error(`compile failed: ${JSON.stringify(r.diagnostics)}`);
  return r.artifact;
}

/**
 * Rewrite the honest compiled artifact into the codePartLenSlots-only shape.
 * Every precondition is asserted so a compiler change cannot silently turn
 * this into a test of something else.
 */
function deriveCodePartLenOnly(honest: RunarArtifact): RunarArtifact {
  expect(honest.constructorSlots ?? []).toHaveLength(0);
  expect(honest.codePartLenSlots ?? []).toHaveLength(0);
  const sep = honest.codeSepIndexSlots ?? [];
  expect(sep).toHaveLength(1);
  expect(sep[0]!.codeSepIndex).toBe(1);

  let script = honest.script;
  const sepAt = sep[0]!.byteOffset * 2;
  expect(script.slice(sepAt, sepAt + 2)).toBe('00');
  script = script.slice(0, sepAt) + '51' + script.slice(sepAt + 2); // OP_1 = encodeScriptNumber(1)

  const pins = [...script.matchAll(PIN_RE)];
  expect(pins).toHaveLength(1);
  const pinAt = pins[0]!.index!;
  const valueByteOffset = pinAt / 2 + 2;
  script = script.slice(0, valueByteOffset * 2) + '00000000' + script.slice(valueByteOffset * 2 + 8);

  const { codeSepIndexSlots: _drop, ...rest } = honest;
  return { ...rest, script, codePartLenSlots: [{ byteOffset: valueByteOffset }] };
}

describe('F-0141: codePartLenSlots are patched when they are the only template slots', () => {
  it('TINY: getLockingScript writes the code-part length (matches the Java SDK)', () => {
    const c = new RunarContract(TINY_ARTIFACT, []);
    expect(c.getLockingScript()).toBe(TINY_EXPECTED);
  });

  it('DERIVED: the locking script equals the one built from the honest compiled artifact', () => {
    const honest = compileNoParamLog();
    const derived = deriveCodePartLenOnly(honest);
    const want = new RunarContract(honest, []).getLockingScript();
    const got = new RunarContract(derived, []).getLockingScript();
    expect(got).toBe(want);
    // And the pin carries the real code length, not the 00000000 placeholder.
    const codeLen = (honest.script.length / 2).toString(16).padStart(8, '0').match(/../g)!.reverse().join('');
    expect(got).toContain(`7604${codeLen}819c69`);
  });

  it('DERIVED: deploy + spend is accepted by the @bsv/sdk interpreter (MockProvider validates broadcasts)', async () => {
    const derived = deriveCodePartLenOnly(compileNoParamLog());
    const provider = new MockProvider('testnet');
    const signer = new LocalSigner('0000000000000000000000000000000000000000000000000000000000000003');
    provider.addUtxo(await signer.getAddress(), {
      txid: '03'.repeat(32),
      outputIndex: 0,
      satoshis: 500_000,
      script: buildP2PKHScript(await signer.getPublicKey()),
    });

    const contract = new RunarContract(derived, []);
    await contract.deploy(provider, signer, { satoshis: 10_000 });
    await contract.call('append', ['abcd'], provider, signer);

    const txs = provider.getBroadcastedTxs();
    expect(txs).toHaveLength(2);
    expect(contract.state.log).toBe('abcd');
    // The spend really consumed the deployed output.
    const deployTx = Transaction.fromHex(txs[0]!);
    const callTx = Transaction.fromHex(txs[1]!);
    expect(callTx.inputs[0]!.sourceTXID).toBe(deployTx.id('hex'));
  });
});
