/**
 * F-0925: `getStateScript()` is the serialized STATE TAIL (the mutable
 * properties, in declaration order), not "the locking script". The JSDoc, the
 * runar-lang README row and the StatefulSmartContract class doc described it as
 * the locking script and showed a hand-written continuation
 * (`num2bin(amount, 8n) + this.getStateScript()` compared to the output hash)
 * that can never hold: the compiler builds
 * `amount(8LE) || varint(scriptLen) || codePart || OP_RETURN || stateBytes`
 * itself.
 *
 * Proves:
 *  - executed against the real @bsv/sdk Spend engine (MockProvider broadcast
 *    validation): a stateful method asserting `len(this.getStateScript()) == 8n`
 *    for one bigint field is ACCEPTED, and one asserting a length that would be
 *    right for a locking script (anything but 8) is REFUSED, so the value is
 *    the 8-byte state bytes only;
 *  - the three JSDoc blocks in runar-lang/src/index.ts and the README row no
 *    longer say "locking script" for getStateScript, no longer carry the
 *    `num2bin(amount, 8n) + this.getStateScript()` example, and say the value
 *    is the state / mutable properties.
 * Does not prove: that the JSDoc is otherwise complete; the serialization of
 * variable-length state types (covered by f0048 / n045 tests).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compile } from 'runar-compiler';
import { RunarContract, MockProvider, LocalSigner } from 'runar-sdk';
import { PrivateKey } from '@bsv/sdk';
import type { RunarArtifact } from 'runar-ir-schema';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../../../..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');
const flat = (s: string) => s.replace(/\s*\n\s*(\/\/\/?|\*|#)?\s*/g, ' ');

const PRIV = PrivateKey.fromString('c3'.repeat(32), 16);
const PKH = PRIV.toPublicKey().toHash('hex') as string;

const src = (name: string, expected: string) => `import { StatefulSmartContract, assert, len } from 'runar-lang';

class ${name} extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  public bump() {
    assert(len(this.getStateScript()) == ${expected}n);
    this.count = this.count + 1n;
  }
}
`;

async function bump(name: string, expected: string): Promise<string | null> {
  const r = compile(src(name, expected), { fileName: `${name}.runar.ts` });
  if (!r.success || !r.artifact) throw new Error(r.diagnostics.map((d) => d.message).join('; '));
  const signer = new LocalSigner(PRIV.toString());
  const provider = new MockProvider();
  provider.enableBroadcastValidation();
  provider.addUtxo(await signer.getAddress(), {
    txid: 'ef'.repeat(32),
    outputIndex: 0,
    satoshis: 5_000_000,
    script: '76a914' + PKH + '88ac',
  });
  const contract = new RunarContract(r.artifact as unknown as RunarArtifact, [5n]);
  contract.connect(provider, signer);
  await contract.deploy({ satoshis: 1000 });
  try {
    await contract.call('bump', [], { satoshis: 1000 });
    return null;
  } catch (e) {
    return e instanceof Error ? e.message : String(e);
  }
}

describe('F-0925: getStateScript() is the state tail only', () => {
  it('len(getStateScript()) == 8 + 32 is accepted for one bigint field and the outpoint field', async () => {
    expect(await bump('GssForty', '40')).toBeNull();
  }, 120_000);

  it('a locking-script-sized length is refused', async () => {
    const err = await bump('GssNine', '9');
    expect(err).not.toBeNull();
    expect(err).toMatch(/Script evaluation error/);
  }, 120_000);

  const index = read('packages/runar-lang/src/index.ts');
  const docBefore = (marker: string) => {
    const i = index.indexOf(marker);
    expect(i, marker).toBeGreaterThan(-1);
    return flat(index.slice(index.lastIndexOf('/**', i), i));
  };

  it('SmartContract.getStateScript JSDoc describes the state tail, not a locking script', () => {
    const doc = docBefore("protected getStateScript(): ByteString {\n    throw new Error(\n      'SmartContract.");
    expect(doc).not.toMatch(/(?:generate|returns?) the (?:serialized )?locking script/i);
    expect(doc).toMatch(/NOT the locking script/);
    expect(doc).not.toMatch(/num2bin\(amount, 8n\) \+ this\.getStateScript\(\)/);
    expect(doc).toMatch(/state/i);
    expect(doc).toMatch(/mutable|non-readonly/i);
  });

  it('UnsafeSmartContract.getStateScript JSDoc describes the state tail, not a locking script', () => {
    const doc = docBefore("protected getStateScript(): ByteString {\n    throw new Error(\n      'UnsafeSmartContract.");
    expect(doc).not.toMatch(/Generate the locking script/i);
    expect(doc).toMatch(/state/i);
  });

  it('StatefulSmartContract class doc does not equate hash256(getStateScript()) with the output hash', () => {
    const i = index.indexOf('export abstract class StatefulSmartContract');
    const doc = flat(index.slice(index.lastIndexOf('/**', i), i));
    expect(doc).not.toMatch(/assert\(hash256\(this\.getStateScript\(\)\)\s*===/);
    expect(doc).toMatch(/OP_RETURN/);
  });

  it('runar-lang README row says state, not locking script', () => {
    const row = read('packages/runar-lang/README.md')
      .split('\n')
      .find((l) => l.includes('this.getStateScript()'))!;
    expect(row).not.toMatch(/Returns the serialized locking script/i);
    expect(row).toMatch(/state tail/i);
  });
});
